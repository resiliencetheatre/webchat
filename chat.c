#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <microhttpd.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <sqlite3.h>
#include "build/assets.h"

#define BODY_LIMIT 8192
#define TEXT_LIMIT 2048
#define FILE_LIMIT (2U*1024U*1024U)
#define TRANSFER_LIMIT 4
static sqlite3_int64 file_quota=100LL*1024*1024;
static unsigned active_uploads,active_downloads;
static sqlite3 *db;
static int secure_cookie;
static int retention_hours;
static volatile sig_atomic_t stopping;
struct request {
    size_t len; int overflow; char body[BODY_LIMIT+1];
    int is_upload,upload_error,key_seen,file_seen;
    sqlite3_int64 participant;
    struct MHD_PostProcessor *processor;
    struct timespec started;
    size_t received,key_len,file_len,capacity;
    char key[129],filename[256]; unsigned char *file;
};
static void stop(int sig) { (void)sig; stopping=1; }
static int sql(const char *s) { return sqlite3_exec(db,s,NULL,NULL,NULL)==SQLITE_OK; }
static sqlite3_stmt *prepare(const char *s) {
    sqlite3_stmt *st=NULL;
    if(sqlite3_prepare_v2(db,s,-1,&st,NULL)!=SQLITE_OK) return NULL;
    return st;
}
static void bind_text(sqlite3_stmt *st,int i,const char *s) { sqlite3_bind_text(st,i,s,-1,SQLITE_TRANSIENT); }
static enum MHD_Result reply_with_revision(struct MHD_Connection *c,unsigned code,const char *body,const char *mime,const char *cookie,const char *revision) {
    struct MHD_Response *r=MHD_create_response_from_buffer(strlen(body),(void *)body,MHD_RESPMEM_MUST_COPY);
    if(!r) return MHD_NO;
    MHD_add_response_header(r,"Content-Type",mime);
    MHD_add_response_header(r,"Cache-Control","no-store");
    MHD_add_response_header(r,"X-Content-Type-Options","nosniff");
    MHD_add_response_header(r,"Referrer-Policy","no-referrer");
    MHD_add_response_header(r,"Content-Security-Policy","default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    if(cookie) MHD_add_response_header(r,"Set-Cookie",cookie);
    char retention[12];
    snprintf(retention,sizeof retention,"%d",retention_hours);
    MHD_add_response_header(r,"X-Webchat-Retention-Hours",retention);
    if(revision) MHD_add_response_header(r,"X-Webchat-History-Revision",revision);
    enum MHD_Result result=MHD_queue_response(c,code,r);
    MHD_destroy_response(r); return result;
}
static enum MHD_Result reply(struct MHD_Connection *c,unsigned code,const char *body,const char *mime,const char *cookie) {
    return reply_with_revision(c,code,body,mime,cookie,NULL);
}
static enum MHD_Result error(struct MHD_Connection *c,unsigned code,const char *msg) {
    char b[256]; snprintf(b,sizeof b,"{\"error\":\"%s\"}",msg);
    return reply(c,code,b,"application/json; charset=utf-8",NULL);
}
/* SQLite's string builder provides bounded-by-input JSON construction. */
static void quote(sqlite3_str *s,const char *p) {
    sqlite3_str_appendall(s,"\"");
    for(const unsigned char *q=(const unsigned char *)p;*q;q++) {
        if(*q=='"'||*q=='\\') sqlite3_str_appendf(s,"\\%c",*q);
        else if(*q<32) sqlite3_str_appendf(s,"\\u%04x",*q);
        else sqlite3_str_appendchar(s,1,(char)*q);
    }
    sqlite3_str_appendall(s,"\"");
}
static void message_json(sqlite3_str *s,sqlite3_stmt *st) {
    sqlite3_str_appendf(s,"{\"id\":\"%lld\",\"nick\":",sqlite3_column_int64(st,0));
    quote(s,(const char *)sqlite3_column_text(st,1));
    sqlite3_str_appendall(s,",\"text\":"); quote(s,(const char *)sqlite3_column_text(st,2));
    sqlite3_str_appendall(s,",\"timestamp\":"); quote(s,(const char *)sqlite3_column_text(st,3));
    if(sqlite3_column_count(st)>4&&sqlite3_column_type(st,4)!=SQLITE_NULL) {
        sqlite3_str_appendf(s,",\"attachment\":{\"id\":\"%lld\",\"filename\":",sqlite3_column_int64(st,0));
        quote(s,(const char *)sqlite3_column_text(st,4));
        sqlite3_str_appendf(s,",\"size\":%lld}",sqlite3_column_int64(st,5));
    }
    sqlite3_str_appendall(s,"}");
}
static enum MHD_Result json_reply(struct MHD_Connection *c,unsigned code,sqlite3_str *s,const char *cookie) {
    char *b=sqlite3_str_finish(s);
    if(!b) return error(c,500,"Out of memory");
    enum MHD_Result r=reply(c,code,b,"application/json; charset=utf-8",cookie); sqlite3_free(b); return r;
}
static int hex(unsigned char c) {
    if(c>='0'&&c<='9') return c-'0';
    if(c>='a'&&c<='f') return c-'a'+10;
    if(c>='A'&&c<='F') return c-'A'+10;
    return -1;
}
static int decode(char *p) {
    char *out=p;
    for(char *q=p;*q;q++) {
        unsigned char v=(unsigned char)*q;
        if(v=='%') {
            if(!q[1]||!q[2]||hex(q[1])<0||hex(q[2])<0) return 0;
            v=(unsigned char)(hex(q[1])*16+hex(q[2])); q+=2;
        } else if(v=='+') v=' ';
        if(!v) return 0;
        *out++=(char)v;
    }
    *out=0; return 1;
}
/* Strict form fields: unknown and duplicate fields are rejected. */
static int form_fields(char *body,const char *key1,char **v1,const char *key2,char **v2,const char *key3,char **v3) {
    *v1=NULL; if(v2) *v2=NULL; if(v3) *v3=NULL;
    char *p=body;
    while(*p) {
        char *next=strchr(p,'&'); if(next) *next++=0;
        char *eq=strchr(p,'='); if(!eq) return 0; *eq++=0;
        if(!decode(p)||!decode(eq)) return 0;
        if(!strcmp(p,key1)&&!*v1) *v1=eq;
        else if(key2&&!strcmp(p,key2)&&!*v2) *v2=eq;
        else if(key3&&!strcmp(p,key3)&&!*v3) *v3=eq;
        else return 0;
        if(!next) break;
        if(!*next) return 0;
        p=next;
    }
    return *v1&&(!key2||*v2)&&(!key3||*v3);
}
static int form(char *body,const char *key1,char **v1,const char *key2,char **v2) {
    return form_fields(body,key1,v1,key2,v2,NULL,NULL);
}
static int valid_ascii(const char *s,size_t max) {
    size_t n=strlen(s); if(!n||n>max) return 0;
    for(;*s;s++) if(!((*s>='a'&&*s<='z')||(*s>='A'&&*s<='Z')||(*s>='0'&&*s<='9')||*s=='_'||*s=='-')) return 0;
    return 1;
}
static int utf8(const char *s) {
    const unsigned char *p=(const unsigned char *)s;
    while(*p) {
        uint32_t cp; int n; unsigned char c=*p++;
        if(c<128) continue;
        if(c>=0xc2&&c<=0xdf) { cp=c&31; n=1; }
        else if(c>=0xe0&&c<=0xef) { cp=c&15; n=2; }
        else if(c>=0xf0&&c<=0xf4) { cp=c&7; n=3; }
        else return 0;
        int count=n;
        while(n--) { if((*p&0xc0)!=0x80) return 0; cp=(cp<<6)|(*p++&63); }
        if((count==2&&cp<0x800)||(count==3&&cp<0x10000)||cp>0x10ffff||(cp>=0xd800&&cp<=0xdfff)) return 0;
    }
    return 1;
}
static void digest(const char *token,unsigned char out[SHA256_DIGEST_LENGTH]) { SHA256((const unsigned char *)token,strlen(token),out); }
static sqlite3_int64 identity(struct MHD_Connection *c) {
    const char *token=MHD_lookup_connection_value(c,MHD_COOKIE_KIND,"webchat_session");
    if(!token||strlen(token)!=64) return 0;
    unsigned char hash[SHA256_DIGEST_LENGTH]; digest(token,hash);
    sqlite3_stmt *st=prepare("SELECT s.participant_id FROM sessions s JOIN participants p ON p.id=s.participant_id WHERE s.digest=? AND p.retired=0 AND p.credential IS NOT NULL AND s.expires>unixepoch()");
    if(!st) return 0;
    sqlite3_bind_blob(st,1,hash,sizeof hash,SQLITE_TRANSIENT);
    sqlite3_int64 id=sqlite3_step(st)==SQLITE_ROW?sqlite3_column_int64(st,0):0;
    sqlite3_finalize(st); return id;
}
static enum MHD_Result participant(struct MHD_Connection *c,sqlite3_int64 id,const char *cookie) {
    sqlite3_stmt *st=prepare("SELECT nick FROM participants WHERE id=?");
    if(!st) return error(c,500,"Database error");
    sqlite3_bind_int64(st,1,id);
    if(sqlite3_step(st)!=SQLITE_ROW) { sqlite3_finalize(st); return error(c,500,"Database error"); }
    sqlite3_str *s=sqlite3_str_new(db);
    sqlite3_str_appendf(s,"{\"id\":\"%lld\",\"nick\":",id);
    quote(s,(const char *)sqlite3_column_text(st,0)); sqlite3_str_appendall(s,"}"); sqlite3_finalize(st);
    return json_reply(c,200,s,cookie);
}
static int random_token(char token[65]) {
    unsigned char b[32]; size_t n=0;
    int fd=open("/dev/urandom",O_RDONLY); if(fd<0) return 0;
    while(n<sizeof b) { ssize_t r=read(fd,b+n,sizeof b-n); if(r<0&&errno==EINTR) continue; if(r<=0) { close(fd); return 0; } n+=(size_t)r; }
    close(fd);
    for(size_t i=0;i<sizeof b;i++) snprintf(token+2*i,3,"%02x",b[i]);
    return 1;
}
#define SALT_SIZE 64
#define PASSWORD_HASH_SIZE 32
#define CREDENTIAL_SIZE (SALT_SIZE + PASSWORD_HASH_SIZE)

static int password_hash(const char *password,const unsigned char *salt,unsigned char *out) {
    return EVP_PBE_scrypt(password,strlen(password),salt,SALT_SIZE,32768,8,1,
                         64ULL*1024*1024,out,PASSWORD_HASH_SIZE)==1;
}
static int valid_password(const char *s,size_t min) {
    size_t n=strlen(s);
    if(n<min||n>256||!utf8(s)) return 0;
    size_t characters=0;
    for(const unsigned char *p=(const unsigned char *)s;*p;p++) {
        if((*p&0xc0)!=0x80) characters++;
    }
    return characters>=min;
}
static enum MHD_Result login(struct MHD_Connection *c,char *body) {
    char *nick,*password;
    if(!form(body,"nick",&nick,"password",&password)||!valid_ascii(nick,24)||!valid_password(password,1))
        return error(c,400,"Enter a valid nick and password");
    /* Bound password hashing work across the listener, even behind a proxy. */
    static struct timespec window;
    static unsigned attempts;
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now)!=0) return error(c,500,"Clock unavailable");
    if(now.tv_sec-window.tv_sec>=60) { window=now; attempts=0; }
    if(attempts>=30) return error(c,429,"Too many login attempts. Try again in a minute");
    attempts++;
    unsigned char credential[CREDENTIAL_SIZE]={0},computed[PASSWORD_HASH_SIZE];
    sqlite3_stmt *st=prepare("SELECT id,credential FROM participants WHERE nick=? AND retired=0");
    if(!st) return error(c,500,"Database error");
    bind_text(st,1,nick);
    int rc=sqlite3_step(st);
    sqlite3_int64 id=0;
    if(rc==SQLITE_ROW&&sqlite3_column_bytes(st,1)==CREDENTIAL_SIZE) {
        id=sqlite3_column_int64(st,0);
        memcpy(credential,sqlite3_column_blob(st,1),sizeof credential);
    }
    sqlite3_finalize(st);
    if(rc!=SQLITE_ROW&&rc!=SQLITE_DONE) return error(c,500,"Database error");
    if(!password_hash(password,credential,computed)) return error(c,500,"Password hashing failed");
    if(CRYPTO_memcmp(computed,credential+SALT_SIZE,sizeof computed)||!id)
        return error(c,401,"Invalid nick or password");

    char token[65],cookie[256]; unsigned char hash[SHA256_DIGEST_LENGTH];
    if(!random_token(token)) return error(c,500,"Random source unavailable");
    digest(token,hash);
    /* A reset may commit during hashing. Only issue a session for the credential we verified. */
    st=prepare("INSERT INTO sessions(digest,participant_id,expires) SELECT ?,id,unixepoch()+2592000 FROM participants WHERE id=? AND retired=0 AND credential=?");
    if(!st) return error(c,500,"Database error");
    sqlite3_bind_blob(st,1,hash,sizeof hash,SQLITE_TRANSIENT);
    sqlite3_bind_int64(st,2,id);
    sqlite3_bind_blob(st,3,credential,sizeof credential,SQLITE_TRANSIENT);
    rc=sqlite3_step(st); sqlite3_finalize(st);
    if(rc!=SQLITE_DONE) return error(c,503,"Unable to start session. Try again");
    if(!sqlite3_changes(db)) return error(c,401,"Invalid nick or password");
    snprintf(cookie,sizeof cookie,"webchat_session=%s; Max-Age=2592000; HttpOnly; SameSite=Lax; Path=/%s",token,secure_cookie?"; Secure":"");
    return participant(c,id,cookie);
}

static enum MHD_Result logout(struct MHD_Connection *c) {
    const char *token=MHD_lookup_connection_value(c,MHD_COOKIE_KIND,"webchat_session");
    if(token&&strlen(token)==64) {
        unsigned char hash[SHA256_DIGEST_LENGTH];
        digest(token,hash);
        sqlite3_stmt *st=prepare("DELETE FROM sessions WHERE digest=?");
        if(!st) return error(c,500,"Could not log out");
        sqlite3_bind_blob(st,1,hash,sizeof hash,SQLITE_TRANSIENT);
        int rc=sqlite3_step(st);
        sqlite3_finalize(st);
        if(rc!=SQLITE_DONE) return error(c,503,"Could not log out. Try again");
    }
    const char *cookie=secure_cookie?
        "webchat_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax; Secure":
        "webchat_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax";
    return reply(c,200,"{}","application/json; charset=utf-8",cookie);
}

static enum MHD_Result check_invite(struct MHD_Connection *c,char *body) {
    char *token;
    if(!form(body,"token",&token,NULL,NULL)||strlen(token)!=64||!valid_ascii(token,64))
        return error(c,410,"Registration link is invalid, expired, or already used");
    unsigned char hash[SHA256_DIGEST_LENGTH];
    digest(token,hash);
    sqlite3_stmt *st=prepare("SELECT 1 FROM invites WHERE digest=? AND expires>unixepoch()");
    if(!st) return error(c,500,"Could not check registration link");
    sqlite3_bind_blob(st,1,hash,sizeof hash,SQLITE_TRANSIENT);
    int rc=sqlite3_step(st);
    sqlite3_finalize(st);
    if(rc==SQLITE_DONE) return error(c,410,"Registration link is invalid, expired, or already used");
    if(rc!=SQLITE_ROW) return error(c,500,"Could not check registration link");
    return reply(c,200,"{}","application/json; charset=utf-8",NULL);
}

static enum MHD_Result register_account(struct MHD_Connection *c,char *body) {
    char *nick,*password,*token;
    if(!form_fields(body,"nick",&nick,"password",&password,"token",&token)||
       !valid_ascii(nick,24)||!valid_password(password,6)||strlen(token)!=64||!valid_ascii(token,64))
        return error(c,400,"Use a valid nick and a password of at least 6 characters and at most 256 UTF-8 bytes");
    unsigned char hash[SHA256_DIGEST_LENGTH],credential[CREDENTIAL_SIZE];
    digest(token,hash);
    if(!sql("BEGIN IMMEDIATE")) return error(c,503,"Database busy");
    sqlite3_stmt *st=prepare("SELECT coalesce(i.participant_id,0),p.nick FROM invites i LEFT JOIN participants p ON p.id=i.participant_id WHERE i.digest=? AND i.expires>unixepoch()");
    if(!st) goto fail;
    sqlite3_bind_blob(st,1,hash,sizeof hash,SQLITE_TRANSIENT);
    int rc=sqlite3_step(st);
    if(rc!=SQLITE_ROW) {
        sqlite3_finalize(st);
        if(rc!=SQLITE_DONE) goto fail;
        sql("ROLLBACK"); return error(c,410,"Registration link expired or already used");
    }
    sqlite3_int64 target=sqlite3_column_int64(st,0);
    int matches=!target||sqlite3_stricmp(nick,(const char *)sqlite3_column_text(st,1))==0;
    sqlite3_finalize(st);
    if(!matches) { sql("ROLLBACK"); return error(c,400,"Use the nick this link was issued for"); }

    char salt[65];
    if(!random_token(salt)) goto fail;
    memcpy(credential,salt,SALT_SIZE);
    if(!password_hash(password,credential,credential+SALT_SIZE)) goto fail;
    st=prepare(target?"UPDATE participants SET credential=? WHERE id=? AND retired=0 AND credential IS NULL":
                      "INSERT INTO participants(credential,nick) VALUES(?,?)");
    if(!st) goto fail;
    sqlite3_bind_blob(st,1,credential,sizeof credential,SQLITE_TRANSIENT);
    if(target) sqlite3_bind_int64(st,2,target); else bind_text(st,2,nick);
    rc=sqlite3_step(st); sqlite3_finalize(st);
    if(rc==SQLITE_CONSTRAINT&&!target) { sql("ROLLBACK"); return error(c,409,"Nick already taken"); }
    if(rc!=SQLITE_DONE||!sqlite3_changes(db)) goto fail;
    sqlite3_int64 id=target?target:sqlite3_last_insert_rowid(db);
    st=prepare("DELETE FROM invites WHERE digest=? AND expires>unixepoch()");
    if(!st) goto fail;
    sqlite3_bind_blob(st,1,hash,sizeof hash,SQLITE_TRANSIENT);
    rc=sqlite3_step(st); sqlite3_finalize(st);
    if(rc!=SQLITE_DONE) goto fail;
    if(!sqlite3_changes(db)) { sql("ROLLBACK"); return error(c,410,"Registration link expired"); }
    if(!sql("COMMIT")) goto fail;
    return participant(c,id,NULL);
fail:
    sql("ROLLBACK"); return error(c,500,"Could not register account");
}

/* Caller holds the write transaction. Keep retired author rows for history. */
static int revoke_account(sqlite3_int64 id,int retire) {
    const char *statements[]={
        retire?"UPDATE participants SET credential=NULL,retired=1 WHERE id=?":
               "UPDATE participants SET credential=NULL WHERE id=?",
        "DELETE FROM sessions WHERE participant_id=?",
        "DELETE FROM invites WHERE participant_id=?"
    };
    for(size_t i=0;i<sizeof statements/sizeof *statements;i++) {
        sqlite3_stmt *st=prepare(statements[i]);
        if(!st) return 0;
        int rc=sqlite3_bind_int64(st,1,id);
        if(rc==SQLITE_OK) rc=sqlite3_step(st);
        sqlite3_finalize(st);
        if(rc!=SQLITE_DONE) return 0;
    }
    return 1;
}

static int query_users(void) {
    sqlite3_stmt *st=prepare("SELECT nick,credential IS NOT NULL FROM participants WHERE retired=0 ORDER BY nick");
    if(!st) goto fail;
    puts("NICK\tSTATUS");
    int rc;
    while((rc=sqlite3_step(st))==SQLITE_ROW)
        printf("%s\t%s\n",sqlite3_column_text(st,0),sqlite3_column_int(st,1)?"active":"locked");
    sqlite3_finalize(st);
    if(rc==SQLITE_DONE) return fflush(stdout)==0;
fail:
    fprintf(stderr,"Could not query users: %s\n",sqlite3_errmsg(db));
    return 0;
}

static int delete_user(const char *nick) {
    if(!sql("BEGIN IMMEDIATE")) goto fail;
    sqlite3_stmt *st=prepare("SELECT id FROM participants WHERE nick=? AND retired=0");
    if(!st) goto fail;
    bind_text(st,1,nick);
    int rc=sqlite3_step(st);
    sqlite3_int64 id=rc==SQLITE_ROW?sqlite3_column_int64(st,0):0;
    sqlite3_finalize(st);
    if(rc==SQLITE_DONE) {
        sql("ROLLBACK");
        fprintf(stderr,"Nickname not found\n");
        return 0;
    }
    if(rc!=SQLITE_ROW||!revoke_account(id,1)||!sql("COMMIT")) goto fail;
    fprintf(stderr,"User deleted. Their chat history was kept.\n");
    return 1;
fail:
    fprintf(stderr,"Could not delete user: %s\n",sqlite3_errmsg(db));
    sql("ROLLBACK");
    return 0;
}

static int create_invite(const char *origin,const char *nick) {
    char token[65]; unsigned char hash[SHA256_DIGEST_LENGTH];
    if(!random_token(token)||!sql("BEGIN IMMEDIATE")) goto fail;
    digest(token,hash);
    sqlite3_int64 target=0;
    if(nick) {
        sqlite3_stmt *st=prepare("SELECT id FROM participants WHERE nick=? AND retired=0");
        if(!st) goto fail;
        bind_text(st,1,nick);
        int rc=sqlite3_step(st);
        if(rc==SQLITE_ROW) target=sqlite3_column_int64(st,0);
        sqlite3_finalize(st);
        if(rc==SQLITE_DONE) { sql("ROLLBACK"); fprintf(stderr,"Nickname not found\n"); return 0; }
        if(rc!=SQLITE_ROW) goto fail;
        if(!revoke_account(target,0)) goto fail;
    }
    if(!sql("DELETE FROM invites WHERE expires<=unixepoch()")) goto fail;
    sqlite3_stmt *st=prepare("INSERT INTO invites(digest,participant_id,expires) VALUES(?,?,unixepoch()+3600)");
    if(!st) goto fail;
    sqlite3_bind_blob(st,1,hash,sizeof hash,SQLITE_TRANSIENT);
    if(target) sqlite3_bind_int64(st,2,target); else sqlite3_bind_null(st,2);
    int rc=sqlite3_step(st); sqlite3_finalize(st);
    if(rc!=SQLITE_DONE||!sql("COMMIT")) goto fail;
    printf("%.*s/#register=%s\n",(int)(strlen(origin)-(origin[strlen(origin)-1]=='/')),origin,token);
    return fflush(stdout)==0;
fail:
    fprintf(stderr,"Could not issue registration link: %s\n",sqlite3_errmsg(db));
    sql("ROLLBACK"); return 0;
}
static int valid_origin(const char *value) {
    const char *p;
    if(!strncmp(value,"https://",8)) p=value+8;
    else if(!strncmp(value,"http://",7)) p=value+7;
    else return 0;
    size_t n=strlen(p);
    if(n&&p[n-1]=='/') n--;
    if(!n||n>255) return 0;
    for(size_t i=0;i<n;i++) {
        unsigned char c=(unsigned char)p[i];
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||
             c=='.'||c=='-'||c==':'||c=='['||c==']')) return 0;
    }
    return 1;
}
static enum MHD_Result participants(struct MHD_Connection *c) {
    sqlite3_stmt *st=prepare("SELECT id,nick FROM participants WHERE retired=0 ORDER BY nick COLLATE NOCASE,id");
    if(!st) return error(c,500,"Database error");
    sqlite3_str *s=sqlite3_str_new(db); sqlite3_str_appendall(s,"[");
    int rc,first=1;
    while((rc=sqlite3_step(st))==SQLITE_ROW) {
        if(!first) sqlite3_str_appendall(s,",");
        first=0;
        sqlite3_str_appendf(s,"{\"id\":\"%lld\",\"nick\":",sqlite3_column_int64(st,0));
        quote(s,(const char *)sqlite3_column_text(st,1));
        sqlite3_str_appendall(s,"}");
    }
    sqlite3_finalize(st); sqlite3_str_appendall(s,"]");
    if(rc!=SQLITE_DONE) { sqlite3_free(sqlite3_str_finish(s)); return error(c,500,"Database error"); }
    return json_reply(c,200,s,NULL);
}
static enum MHD_Result erase_my_messages(struct MHD_Connection *c,sqlite3_int64 id) {
    if(!sql("BEGIN IMMEDIATE")) return error(c,503,"Database busy");
    if(identity(c)!=id) {
        sql("ROLLBACK");
        return error(c,401,"Log in first");
    }
    const char *deletes[]={
        "DELETE FROM attachments WHERE message_id IN (SELECT id FROM messages WHERE participant_id=?)",
        "DELETE FROM messages WHERE participant_id=?"
    };
    for(size_t i=0;i<sizeof deletes/sizeof *deletes;i++) {
        sqlite3_stmt *st=prepare(deletes[i]);
        if(!st) goto fail;
        int rc=sqlite3_bind_int64(st,1,id);
        if(rc==SQLITE_OK) rc=sqlite3_step(st);
        sqlite3_finalize(st);
        if(rc!=SQLITE_DONE) goto fail;
    }
    if(sqlite3_changes(db)>0&&!sql("UPDATE history_state SET revision=revision+1 WHERE id=1")) goto fail;
    if(!sql("COMMIT")) goto fail;
    return reply(c,200,"{}","application/json; charset=utf-8",NULL);
fail:
    sql("ROLLBACK");
    return error(c,500,"Could not erase your messages");
}
static enum MHD_Result messages(struct MHD_Connection *c) {
    const char *after=MHD_lookup_connection_value(c,MHD_GET_ARGUMENT_KIND,"after");
    sqlite3_int64 cursor=0;
    if(after) {
        if(!*after) return error(c,400,"Invalid cursor");
        for(const char *p=after;*p;p++) { if(*p<'0'||*p>'9'||cursor>(INT64_MAX-(*p-'0'))/10) return error(c,400,"Invalid cursor"); cursor=cursor*10+(*p-'0'); }
    }
    /* Read the revision first. A purge between these reads will be picked up
       by the next poll rather than tagging old messages with a new revision. */
    sqlite3_stmt *st=prepare("SELECT revision FROM history_state WHERE id=1");
    if(!st) return error(c,500,"Database error");
    if(sqlite3_step(st)!=SQLITE_ROW) { sqlite3_finalize(st); return error(c,500,"Database error"); }
    char revision[32];
    snprintf(revision,sizeof revision,"%lld",(long long)sqlite3_column_int64(st,0));
    sqlite3_finalize(st);
    st=prepare(after?
      "SELECT m.id,p.nick,m.text,m.created,a.filename,length(a.data) FROM messages m JOIN participants p ON p.id=m.participant_id LEFT JOIN attachments a ON a.message_id=m.id WHERE m.id>? ORDER BY m.id LIMIT 50":
      "SELECT id,nick,text,created,filename,bytes FROM (SELECT m.id,p.nick,m.text,m.created,a.filename,length(a.data) AS bytes FROM messages m JOIN participants p ON p.id=m.participant_id LEFT JOIN attachments a ON a.message_id=m.id ORDER BY m.id DESC LIMIT 50) ORDER BY id");
    if(!st) return error(c,500,"Database error");
    if(after) sqlite3_bind_int64(st,1,cursor);
    sqlite3_str *s=sqlite3_str_new(db); sqlite3_str_appendall(s,"["); int rc,first=1;
    while((rc=sqlite3_step(st))==SQLITE_ROW) { if(!first) sqlite3_str_appendall(s,","); first=0; message_json(s,st); }
    sqlite3_finalize(st); sqlite3_str_appendall(s,"]");
    if(rc!=SQLITE_DONE) { sqlite3_free(sqlite3_str_finish(s)); return error(c,500,"Database error"); }
    char *body=sqlite3_str_finish(s);
    if(!body) return error(c,500,"Out of memory");
    enum MHD_Result result=reply_with_revision(c,200,body,"application/json; charset=utf-8",NULL,revision);
    sqlite3_free(body);
    return result;
}
static enum MHD_Result send_message(struct MHD_Connection *c,sqlite3_int64 id,char *body) {
    char *text,*key;
    if(!form(body,"text",&text,"client_message_id",&key)||!valid_ascii(key,128)||!utf8(text)||!strlen(text)||strlen(text)>TEXT_LIMIT||strspn(text," \t\r\n")==strlen(text)) return error(c,400,"Invalid text or client_message_id");
    if(!sql("BEGIN IMMEDIATE")) return error(c,503,"Database busy");
    if(identity(c)!=id) { sql("ROLLBACK"); return error(c,401,"Log in first"); }
    sqlite3_stmt *st=prepare("INSERT INTO messages(participant_id,client_message_id,text) VALUES(?,?,?) ON CONFLICT(participant_id,client_message_id) DO NOTHING");
    if(!st) goto fail;
    sqlite3_bind_int64(st,1,id); bind_text(st,2,key); bind_text(st,3,text);
    int rc=sqlite3_step(st); sqlite3_finalize(st); if(rc!=SQLITE_DONE) goto fail;
    st=prepare("SELECT m.id,p.nick,m.text,m.created,a.filename,length(a.data) FROM messages m JOIN participants p ON p.id=m.participant_id LEFT JOIN attachments a ON a.message_id=m.id WHERE participant_id=? AND client_message_id=?");
    if(!st) goto fail;
    sqlite3_bind_int64(st,1,id); bind_text(st,2,key);
    if(sqlite3_step(st)!=SQLITE_ROW) { sqlite3_finalize(st); goto fail; }
    if(sqlite3_column_type(st,4)!=SQLITE_NULL||strcmp(text,(const char *)sqlite3_column_text(st,2))) { sqlite3_finalize(st); sql("ROLLBACK"); return error(c,409,"Idempotency key already used for different text"); }
    sqlite3_str *s=sqlite3_str_new(db); message_json(s,st); sqlite3_finalize(st);
    if(!sql("COMMIT")) { sqlite3_free(sqlite3_str_finish(s)); goto fail; }
    return json_reply(c,200,s,NULL);
fail:
    sql("ROLLBACK"); return error(c,500,"Database error");
}
/* Upload callbacks run on the same MHD polling thread as all database work. */
static int valid_filename(const char *name) {
    size_t n=strlen(name);
    if(!n||n>255||!utf8(name)||!strcmp(name,".")||!strcmp(name,"..")) return 0;
    for(const unsigned char *p=(const unsigned char *)name;*p;p++)
        if(*p<32||*p==127||*p=='/'||*p=='\\') return 0;
    return 1;
}
static enum MHD_Result upload_part(void *cls,enum MHD_ValueKind kind,const char *key,
    const char *filename,const char *type,const char *encoding,const char *data,uint64_t off,size_t n) {
    (void)kind; (void)type;
    struct request *r=cls;
    if(r->upload_error) return MHD_NO;
    if(encoding&&*encoding) goto bad;
    if(!strcmp(key,"client_message_id")&&!filename) {
        if((off==0&&r->key_seen&&(r->key_len||!n))||off!=r->key_len||n>128-r->key_len||memchr(data,0,n)) goto bad;
        r->key_seen=1;
        memcpy(r->key+r->key_len,data,n); r->key_len+=n; r->key[r->key_len]=0;
    } else if(!strcmp(key,"file")&&filename) {
        /* MHD may notify with zero bytes before the first data chunk. */
        if((off==0&&r->file_seen&&(r->file_len||!n))||off!=r->file_len||
           (r->file_seen&&strcmp(r->filename,filename))) goto bad;
        if(!r->file_seen) {
            if(!valid_filename(filename)) goto bad;
            strcpy(r->filename,filename); r->file_seen=1;
        }
        if(n>FILE_LIMIT-r->file_len) { r->upload_error=413; return MHD_NO; }
        size_t needed=r->file_len+n;
        if(needed>r->capacity) {
            size_t cap=r->capacity?r->capacity:16384;
            while(cap<needed) cap*=2;
            if(cap>FILE_LIMIT) cap=FILE_LIMIT;
            unsigned char *p=realloc(r->file,cap);
            if(!p) { r->upload_error=503; return MHD_NO; }
            r->file=p; r->capacity=cap;
        }
        if(n) memcpy(r->file+r->file_len,data,n);
        r->file_len+=n;
    } else goto bad;
    return MHD_YES;
bad:
    r->upload_error=400; return MHD_NO;
}
static enum MHD_Result file_message(struct MHD_Connection *c,sqlite3_int64 message_id) {
    sqlite3_stmt *st=prepare("SELECT m.id,p.nick,m.text,m.created,a.filename,length(a.data) FROM messages m JOIN participants p ON p.id=m.participant_id LEFT JOIN attachments a ON a.message_id=m.id WHERE m.id=?");
    if(!st) return error(c,500,"Database error");
    sqlite3_bind_int64(st,1,message_id);
    if(sqlite3_step(st)!=SQLITE_ROW) { sqlite3_finalize(st); return error(c,500,"Database error"); }
    sqlite3_str *s=sqlite3_str_new(db); message_json(s,st); sqlite3_finalize(st);
    return json_reply(c,200,s,NULL);
}
static enum MHD_Result save_file(struct MHD_Connection *c,struct request *r) {
    if(!r->file_seen||!r->key_seen||!valid_ascii(r->key,128)) return error(c,400,"Expected one file and a client_message_id");
    if(!sql("BEGIN IMMEDIATE")) return error(c,503,"Database busy");
    if(identity(c)!=r->participant) { sql("ROLLBACK"); return error(c,401,"Log in first"); }
    sqlite3_stmt *st=prepare("SELECT m.id,a.filename,a.data FROM messages m LEFT JOIN attachments a ON a.message_id=m.id WHERE m.participant_id=? AND m.client_message_id=?");
    if(!st) goto fail;
    sqlite3_bind_int64(st,1,r->participant); bind_text(st,2,r->key);
    int rc=sqlite3_step(st);
    if(rc==SQLITE_ROW) {
        sqlite3_int64 id=sqlite3_column_int64(st,0);
        const char *name=(const char *)sqlite3_column_text(st,1);
        int same=name&&!strcmp(name,r->filename)&&(size_t)sqlite3_column_bytes(st,2)==r->file_len;
        if(same&&r->file_len) same=!memcmp(sqlite3_column_blob(st,2),r->file,r->file_len);
        sqlite3_finalize(st); sql("ROLLBACK");
        return same?file_message(c,id):error(c,409,"Idempotency key already used for different content");
    }
    sqlite3_finalize(st); if(rc!=SQLITE_DONE) goto fail;
    st=prepare("SELECT coalesce(sum(length(data)),0) FROM attachments");
    if(!st) goto fail;
    if(sqlite3_step(st)!=SQLITE_ROW) { sqlite3_finalize(st); goto fail; }
    sqlite3_int64 used=sqlite3_column_int64(st,0); sqlite3_finalize(st);
    if(used>file_quota||(sqlite3_int64)r->file_len>file_quota-used) {
        sql("ROLLBACK"); return error(c,507,"Attachment storage quota reached");
    }
    st=prepare("INSERT INTO messages(participant_id,client_message_id,text) VALUES(?,?,?)");
    if(!st) goto fail;
    sqlite3_bind_int64(st,1,r->participant); bind_text(st,2,r->key); bind_text(st,3,r->filename);
    rc=sqlite3_step(st); sqlite3_finalize(st); if(rc!=SQLITE_DONE) goto fail;
    sqlite3_int64 id=sqlite3_last_insert_rowid(db);
    st=prepare("INSERT INTO attachments(message_id,filename,data) VALUES(?,?,?)");
    if(!st) goto fail;
    sqlite3_bind_int64(st,1,id); bind_text(st,2,r->filename);
    sqlite3_bind_blob(st,3,r->file_len?(const void *)r->file:(const void *)"",(int)r->file_len,SQLITE_TRANSIENT);
    rc=sqlite3_step(st); sqlite3_finalize(st);
    if(rc!=SQLITE_DONE||!sql("COMMIT")) goto fail;
    return file_message(c,id);
fail:
    sql("ROLLBACK"); return error(c,500,"Database error");
}
struct download { size_t size; unsigned char *data; };
static ssize_t read_download(void *cls,uint64_t pos,char *buf,size_t max) {
    struct download *d=cls;
    if(pos>=d->size) return MHD_CONTENT_READER_END_OF_STREAM;
    size_t n=d->size-(size_t)pos; if(n>max) n=max;
    memcpy(buf,d->data+(size_t)pos,n); return (ssize_t)n;
}
static void free_download(void *cls) {
    struct download *d=cls; free(d->data); free(d); active_downloads--;
}
static enum MHD_Result download_file(struct MHD_Connection *c,const char *id_text) {
    sqlite3_int64 id=0;
    if(!*id_text) return error(c,400,"Invalid file ID");
    for(const char *p=id_text;*p;p++) {
        if(*p<'0'||*p>'9'||id>(INT64_MAX-(*p-'0'))/10) return error(c,400,"Invalid file ID");
        id=id*10+(*p-'0');
    }
    if(!id) return error(c,400,"Invalid file ID");
    if(active_downloads>=TRANSFER_LIMIT) return error(c,503,"Too many downloads; retry shortly");
    sqlite3_stmt *st=prepare("SELECT filename,data FROM attachments WHERE message_id=?");
    if(!st) return error(c,500,"Database error");
    sqlite3_bind_int64(st,1,id); int rc=sqlite3_step(st);
    if(rc!=SQLITE_ROW) { sqlite3_finalize(st); return error(c,rc==SQLITE_DONE?404:500,"File unavailable"); }
    size_t size=(size_t)sqlite3_column_bytes(st,1);
    const unsigned char *data=sqlite3_column_blob(st,1);
    const char *preview=MHD_lookup_connection_value(c,MHD_GET_ARGUMENT_KIND,"preview");
    const char *mime="application/octet-stream";
    if(preview) {
        static const unsigned char png[]={0x89,'P','N','G',13,10,26,10};
        static const unsigned char jpeg[]={0xff,0xd8,0xff};
        if(size>=sizeof png&&!memcmp(data,png,sizeof png)) mime="image/png";
        else if(size>=sizeof jpeg&&!memcmp(data,jpeg,sizeof jpeg)) mime="image/jpeg";
        else { sqlite3_finalize(st); return error(c,415,"Preview unavailable"); }
    }
    /* Only encoded bytes enter filename*, never raw user-controlled header text. */
    const unsigned char *name=sqlite3_column_text(st,0);
    char disposition[1200]; size_t at=(size_t)snprintf(disposition,sizeof disposition,"attachment; filename=\"download\"; filename*=UTF-8''");
    for(const unsigned char *p=name;*p;p++) at+=(size_t)snprintf(disposition+at,sizeof disposition-at,"%%%02X",*p);
    struct download *d=calloc(1,sizeof *d);
    if(!d) { sqlite3_finalize(st); return error(c,503,"Out of memory"); }
    d->size=size;
    d->data=malloc(d->size?d->size:1);
    if(!d->data) { free(d); sqlite3_finalize(st); return error(c,503,"Out of memory"); }
    if(d->size) memcpy(d->data,data,d->size);
    sqlite3_finalize(st); /* No database statement/transaction survives a slow download. */
    active_downloads++;
    struct MHD_Response *response=MHD_create_response_from_callback(d->size,16384,read_download,d,free_download);
    if(!response) { free_download(d); return error(c,503,"Out of memory"); }
    MHD_add_response_header(response,"Content-Type",mime);
    MHD_add_response_header(response,"Content-Disposition",preview?"inline":disposition);
    MHD_add_response_header(response,"Cache-Control","no-store");
    MHD_add_response_header(response,"X-Content-Type-Options","nosniff");
    MHD_add_response_header(response,"Content-Security-Policy","sandbox; default-src 'none'");
    enum MHD_Result result=MHD_queue_response(c,200,response); MHD_destroy_response(response); return result;
}
static enum MHD_Result begin_upload(struct MHD_Connection *c,struct request *r) {
    r->participant=identity(c);
    if(!r->participant) return error(c,401,"Log in first");
    const char *h=MHD_lookup_connection_value(c,MHD_HEADER_KIND,"X-Webchat");
    if(!h||strcmp(h,"1")) return error(c,403,"X-Webchat header required");
    const char *ct=MHD_lookup_connection_value(c,MHD_HEADER_KIND,"Content-Type");
    if(!ct||strncmp(ct,"multipart/form-data;",20)) return error(c,415,"Use multipart/form-data");
    const char *length=MHD_lookup_connection_value(c,MHD_HEADER_KIND,"Content-Length");
    if(length) {
        char *end; errno=0; unsigned long long n=strtoull(length,&end,10);
        if(errno||*end||n>FILE_LIMIT+BODY_LIMIT) return error(c,413,"File exceeds 2 MiB upload limit");
    }
    if(active_uploads>=TRANSFER_LIMIT) return error(c,503,"Too many uploads; retry shortly");
    r->processor=MHD_create_post_processor(c,8192,upload_part,r);
    if(!r->processor) return error(c,400,"Invalid multipart request");
    r->is_upload=1; active_uploads++; clock_gettime(CLOCK_MONOTONIC,&r->started);
    return MHD_YES;
}
static enum MHD_Result receive_upload(struct MHD_Connection *c,struct request *r,const char *data,size_t *size) {
    struct timespec now; clock_gettime(CLOCK_MONOTONIC,&now);
    if(now.tv_sec-r->started.tv_sec>=30) return MHD_NO;
    if(*size) {
        if(*size>FILE_LIMIT+BODY_LIMIT-r->received) r->upload_error=413;
        else { r->received+=*size; if(!r->upload_error&&MHD_post_process(r->processor,data,*size)!=MHD_YES&&!r->upload_error) r->upload_error=400; }
        *size=0; return MHD_YES;
    }
    if(MHD_destroy_post_processor(r->processor)!=MHD_YES&&!r->upload_error) r->upload_error=400;
    r->processor=NULL;
    if(r->upload_error) return error(c,(unsigned)r->upload_error,r->upload_error==413?"File exceeds 2 MiB upload limit":"Invalid upload");
    return save_file(c,r);
}
static enum MHD_Result asset(struct MHD_Connection *c,const unsigned char *data,size_t len,const char *mime) {
    struct MHD_Response *r=MHD_create_response_from_buffer(len,(void *)data,MHD_RESPMEM_PERSISTENT);
    if(!r) return MHD_NO;
    MHD_add_response_header(r,"Content-Type",mime);
    MHD_add_response_header(r,"X-Content-Type-Options","nosniff");
    MHD_add_response_header(r,"Referrer-Policy","no-referrer");
    MHD_add_response_header(r,"Content-Security-Policy","default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    enum MHD_Result result=MHD_queue_response(c,200,r); MHD_destroy_response(r); return result;
}
static enum MHD_Result handle(void *cls,struct MHD_Connection *c,const char *url,const char *method,const char *version,const char *upload,size_t *size,void **ctx) {
    (void)cls; (void)version;
    if(!*ctx) {
        *ctx=calloc(1,sizeof(struct request));
        if(!*ctx) return MHD_NO;
        if(!strcmp(url,"/api/files")&&!strcmp(method,"POST")) return begin_upload(c,*ctx);
        return MHD_YES;
    }
    struct request *r=*ctx;
    if(r->is_upload) return receive_upload(c,r,upload,size);
    if(*size) {
        if(*size>BODY_LIMIT-r->len) r->overflow=1;
        else if(!r->overflow) { if(memchr(upload,0,*size)) r->overflow=1; else { memcpy(r->body+r->len,upload,*size); r->len+=*size; } }
        *size=0;
        return MHD_YES;
    }
    if(r->overflow) return error(c,413,"Request body too large or contains NUL");
    int get=!strcmp(method,"GET"),post=!strcmp(method,"POST");
    if(get) {
        if(!strcmp(url,"/")) return asset(c,index_html,sizeof index_html,"text/html; charset=utf-8");
        if(!strcmp(url,"/chat.css")) return asset(c,chat_css,sizeof chat_css,"text/css; charset=utf-8");
        if(!strcmp(url,"/chat.js")) return asset(c,chat_js,sizeof chat_js,"text/javascript; charset=utf-8");
    }
    int erase_mine=!strcmp(url,"/api/messages/erase-mine");
    int invite_check=!strcmp(url,"/api/register/check");
    int registration=!strcmp(url,"/api/register"),logout_route=!strcmp(url,"/api/logout");
    int session=!strcmp(url,"/api/session"),msgs=!strcmp(url,"/api/messages"),roster=!strcmp(url,"/api/participants");
    int file_download=!strncmp(url,"/api/files/",11),files=!strcmp(url,"/api/files");
    if(!erase_mine&&!invite_check&&!logout_route&&!registration&&!session&&!msgs&&!roster&&!file_download&&!files) return error(c,404,"Not found");
    if(((erase_mine||invite_check||registration||logout_route)&&!post)||((roster||file_download)&&!get)||files||(!get&&!post)) return error(c,405,"Method not allowed");
    if(post) {
        const char *h=MHD_lookup_connection_value(c,MHD_HEADER_KIND,"X-Webchat");
        const char *ct=MHD_lookup_connection_value(c,MHD_HEADER_KIND,"Content-Type");
        if(!h||strcmp(h,"1")) return error(c,403,"X-Webchat header required");
        if(!ct||strcmp(ct,"application/x-www-form-urlencoded")) return error(c,415,"Use application/x-www-form-urlencoded");
    }
    if(invite_check) return check_invite(c,r->body);
    if(logout_route) return logout(c);
    if(registration) return register_account(c,r->body);
    if(session&&post) return login(c,r->body);
    sqlite3_int64 id=identity(c);
    if(session&&id) return participant(c,id,NULL);
    if(!id) return error(c,401,"Log in first");
    if(erase_mine) {
        if(r->len) return error(c,400,"Expected an empty request body");
        return erase_my_messages(c,id);
    }
    if(file_download) return download_file(c,url+11);
    if(roster) return participants(c);
    return get?messages(c):send_message(c,id,r->body);
}
static void completed(void *cls,struct MHD_Connection *c,void **ctx,enum MHD_RequestTerminationCode why) {
    (void)cls; (void)c; (void)why;
    struct request *r=*ctx;
    if(r) {
        if(r->processor) MHD_destroy_post_processor(r->processor);
        if(r->is_upload) active_uploads--;
        free(r->file); free(r);
    }
    *ctx=NULL;
}
static int initialize_database(void) {
    sqlite3_busy_timeout(db,2000);
    sqlite3_stmt *st=prepare("PRAGMA user_version"); int schema=-1;
    if(st&&sqlite3_step(st)==SQLITE_ROW) schema=sqlite3_column_int(st,0);
    sqlite3_finalize(st);
    if(schema<0||schema>5||!sql("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")||
       (schema==0&&!sql("BEGIN IMMEDIATE; CREATE TABLE participants(id INTEGER PRIMARY KEY,nick TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK(length(nick) BETWEEN 1 AND 24 AND nick NOT GLOB '*[^A-Za-z0-9_-]*')); CREATE TABLE sessions(digest BLOB PRIMARY KEY CHECK(length(digest)=32),participant_id INTEGER NOT NULL REFERENCES participants(id)); CREATE TABLE messages(id INTEGER PRIMARY KEY AUTOINCREMENT,participant_id INTEGER NOT NULL REFERENCES participants(id),client_message_id TEXT NOT NULL CHECK(length(client_message_id) BETWEEN 1 AND 128),text TEXT NOT NULL CHECK(length(CAST(text AS BLOB)) BETWEEN 1 AND 2048),created TEXT NOT NULL DEFAULT(strftime('%Y-%m-%dT%H:%M:%fZ','now')),UNIQUE(participant_id,client_message_id)); PRAGMA user_version=1; COMMIT;"))) {
        fprintf(stderr,"Database initialization failed: %s\n",sqlite3_errmsg(db)); return 0;
    }
    if(schema<2&&!sql("BEGIN IMMEDIATE; CREATE TABLE attachments(message_id INTEGER PRIMARY KEY REFERENCES messages(id), filename TEXT NOT NULL CHECK(length(CAST(filename AS BLOB)) BETWEEN 1 AND 255),data BLOB NOT NULL CHECK(typeof(data)='blob' AND length(data)<=2097152)); PRAGMA user_version=2; COMMIT;")) {
        sql("ROLLBACK"); fprintf(stderr,"Attachment migration failed: %s\n",sqlite3_errmsg(db)); return 0;
    }
    /* Replace the original unconditional UNIQUE constraint with active-name
       uniqueness. Historical authors remain available to message joins. */
    if(schema<3) {
        if(!sql("PRAGMA foreign_keys=OFF;")||!sql(
            "BEGIN IMMEDIATE;"
            "CREATE TABLE participants_new(id INTEGER PRIMARY KEY,nick TEXT NOT NULL COLLATE NOCASE CHECK(length(nick) BETWEEN 1 AND 24 AND nick NOT GLOB '*[^A-Za-z0-9_-]*'),retired INTEGER NOT NULL DEFAULT 0 CHECK(retired IN (0,1)));"
            "INSERT INTO participants_new(id,nick) SELECT id,nick FROM participants;"
            "DROP TABLE participants;"
            "ALTER TABLE participants_new RENAME TO participants;"
            "CREATE UNIQUE INDEX participants_active_nick ON participants(nick COLLATE NOCASE) WHERE retired=0;"
            "PRAGMA user_version=3; COMMIT;")) {
            sql("ROLLBACK"); sql("PRAGMA foreign_keys=ON;");
            fprintf(stderr,"Nickname migration failed: %s\n",sqlite3_errmsg(db)); return 0;
        }
        if(!sql("PRAGMA foreign_keys=ON;")) return 0;
    }
    if(schema<4&&!sql("BEGIN IMMEDIATE; ALTER TABLE participants ADD COLUMN credential BLOB CHECK(credential IS NULL OR length(credential)=96);"
                      "CREATE TABLE invites(digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),participant_id INTEGER REFERENCES participants(id),expires INTEGER NOT NULL);"
                      "DELETE FROM sessions; ALTER TABLE sessions ADD COLUMN expires INTEGER NOT NULL DEFAULT 0; PRAGMA user_version=4; COMMIT;")) {
        fprintf(stderr,"Account migration failed: %s\n",sqlite3_errmsg(db));
        sql("ROLLBACK"); return 0;
    }
    if(schema<5&&!sql("BEGIN IMMEDIATE; CREATE TABLE history_state(id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL);"
                      "INSERT INTO history_state VALUES(1,0); PRAGMA user_version=5; COMMIT;")) {
        fprintf(stderr,"History migration failed: %s\n",sqlite3_errmsg(db));
        sql("ROLLBACK"); return 0;
    }
    return 1;
}
static int clean_database(void) {
    if(!sql("BEGIN IMMEDIATE; DELETE FROM attachments; DELETE FROM messages; DELETE FROM sessions; DELETE FROM invites; DELETE FROM participants; UPDATE history_state SET revision=revision+1 WHERE id=1; COMMIT;")) {
        fprintf(stderr,"Cannot clean database: %s\n",sqlite3_errmsg(db)); sql("ROLLBACK"); return 0;
    }
    fprintf(stderr,"Database cleaned: nicknames, sessions, chat history and shared files removed.\n");
    return 1;
}
static int erase_history(void) {
    if(!sql("BEGIN IMMEDIATE;"
            "DELETE FROM attachments; DELETE FROM messages;"
            "UPDATE history_state SET revision=revision+1 WHERE id=1; COMMIT;")) {
        fprintf(stderr,"Cannot erase history: %s\n",sqlite3_errmsg(db));
        sql("ROLLBACK");
        return 0;
    }
    fprintf(stderr,"Chat history and shared files erased.\n");
    return 1;
}
/* Use one cutoff and transaction for both tables so a file cannot outlive
   its message. Keep the message sequence for tabs with older cursors. */
static void purge_history(sqlite3 *maintenance,int hours) {
    time_t cutoff=time(NULL);
    if(cutoff==(time_t)-1) return;
    cutoff-=hours*3600;
    struct tm utc;
    char timestamp[32];
    if(!gmtime_r(&cutoff,&utc)||!strftime(timestamp,sizeof timestamp,"%Y-%m-%dT%H:%M:%S.000Z",&utc)) return;
    const char *deletes[]={
        "DELETE FROM attachments WHERE message_id IN (SELECT id FROM messages WHERE created<=?)",
        "DELETE FROM messages WHERE created<=?"
    };
    int rc=sqlite3_exec(maintenance,"BEGIN IMMEDIATE",NULL,NULL,NULL);
    for(size_t i=0;rc==SQLITE_OK&&i<sizeof deletes/sizeof *deletes;i++) {
        sqlite3_stmt *st=NULL;
        rc=sqlite3_prepare_v2(maintenance,deletes[i],-1,&st,NULL);
        if(rc==SQLITE_OK) rc=sqlite3_bind_text(st,1,timestamp,-1,SQLITE_STATIC);
        if(rc==SQLITE_OK) {
            rc=sqlite3_step(st);
            if(rc==SQLITE_DONE) rc=SQLITE_OK;
        }
        sqlite3_finalize(st);
    }
    if(rc==SQLITE_OK&&sqlite3_changes(maintenance)>0)
        rc=sqlite3_exec(maintenance,"UPDATE history_state SET revision=revision+1 WHERE id=1",NULL,NULL,NULL);
    if(rc==SQLITE_OK) rc=sqlite3_exec(maintenance,"COMMIT",NULL,NULL,NULL);
    if(rc!=SQLITE_OK) {
        fprintf(stderr,"History purge deferred (SQLite: %s)\n",sqlite3_errstr(rc));
        sqlite3_exec(maintenance,"ROLLBACK",NULL,NULL,NULL);
    }
}
int main(int argc,char **argv) {
    const char *address="127.0.0.1",*path="chat.db"; unsigned long port=8080; int clean=0,invite=0,erase_now=0,erase_on_start=0,query=0; const char *origin=NULL,*reset_nick=NULL,*deleted_nick=NULL;
    for(int i=1;i<argc;i++) {
        if(!strcmp(argv[i],"--clean")) clean=1;
        else if(!strcmp(argv[i],"--query-users")) query=1;
        else if(i+1<argc&&!strcmp(argv[i],"--delete-user")) deleted_nick=argv[++i];
        else if(!strcmp(argv[i],"--erase-now")) erase_now=1;
        else if(!strcmp(argv[i],"--erase-on-start")) erase_on_start=1;
        else if(!strcmp(argv[i],"--create-registration-url")) invite=1;
        else if(i+1<argc&&!strcmp(argv[i],"--base-url")) origin=argv[++i];
        else if(i+1<argc&&!strcmp(argv[i],"--reset-nick")) reset_nick=argv[++i];
        else if(!strcmp(argv[i],"--secure-cookie")) secure_cookie=1;
        else if(i+1<argc&&!strcmp(argv[i],"--bind")) address=argv[++i];
        else if(i+1<argc&&!strcmp(argv[i],"--db")) path=argv[++i];
        else if(i+1<argc&&!strcmp(argv[i],"--retention-hours")) {
            const char *value=argv[++i];
            if(strcmp(value,"6")&&strcmp(value,"12")&&strcmp(value,"24")&&strcmp(value,"48")) goto usage;
            retention_hours=atoi(value);
        }
        else if(i+1<argc&&!strcmp(argv[i],"--file-quota-mib")) {
            char *end; errno=0; const char *value=argv[++i];
            unsigned long long n=strtoull(value,&end,10);
            if(errno||!*value||*value=='-'||*end||!n||n>(unsigned long long)INT64_MAX/(1024*1024)) goto usage;
            file_quota=(sqlite3_int64)n*1024*1024;
        }
        else if(i+1<argc&&!strcmp(argv[i],"--port")) { char *end; errno=0; port=strtoul(argv[++i],&end,10); if(errno||!*argv[i]||*end||port<1||port>65535) goto usage; }
        else goto usage;
    }
    int command_mode=invite+clean+erase_now+query+(deleted_nick!=NULL);
    if(command_mode>1||(command_mode&&(retention_hours||erase_on_start))||
       (retention_hours&&(!strcmp(path,":memory:")||!*path))||(!invite&&(origin||reset_nick))||
       (origin&&!valid_origin(origin))||(reset_nick&&!valid_ascii(reset_nick,24))||(deleted_nick&&!valid_ascii(deleted_nick,24))) goto usage;
    char local_origin[64];
    if(!origin) { snprintf(local_origin,sizeof local_origin,"http://127.0.0.1:%lu",port); origin=local_origin; }
    struct sockaddr_in addr={0}; addr.sin_family=AF_INET; addr.sin_port=htons((uint16_t)port);
    if(inet_pton(AF_INET,address,&addr.sin_addr)!=1) { fprintf(stderr,"Bind must be a numeric IPv4 address\n"); return 1; }
    umask(0077);
    int db_flags=query?SQLITE_OPEN_READONLY:SQLITE_OPEN_READWRITE;
    if(!query&&!deleted_nick) db_flags|=SQLITE_OPEN_CREATE;
    if(sqlite3_open_v2(path,&db,db_flags,NULL)!=SQLITE_OK) { fprintf(stderr,"Cannot open database\n"); sqlite3_close(db); return 1; }
    if(query) { int ok=query_users(); sqlite3_close(db); return ok?0:1; }
    if(!initialize_database()) { sqlite3_close(db); return 1; }
    if(invite) { int ok=create_invite(origin,reset_nick); sqlite3_close(db); return ok?0:1; }
    if(clean) { int ok=clean_database(); sqlite3_close(db); return ok?0:1; }
    if(deleted_nick) {
        int ok=delete_user(deleted_nick);
        sqlite3_close(db); return ok?0:1;
    }
    if(erase_now) { int ok=erase_history(); sqlite3_close(db); return ok?0:1; }
    sqlite3 *maintenance=NULL;
    if(retention_hours) {
        /* The HTTP callbacks own db while the listener is running. */
        if(sqlite3_open_v2(path,&maintenance,SQLITE_OPEN_READWRITE,NULL)!=SQLITE_OK||
           sqlite3_exec(maintenance,"PRAGMA foreign_keys=ON",NULL,NULL,NULL)!=SQLITE_OK) {
            fprintf(stderr,"Cannot open connection for history retention\n");
            sqlite3_close(maintenance); sqlite3_close(db); return 1;
        }
        sqlite3_busy_timeout(maintenance,250);
    }
    if(erase_on_start&&!erase_history()) { sqlite3_close(maintenance); sqlite3_close(db); return 1; }
    if(maintenance) purge_history(maintenance,retention_hours);
    signal(SIGINT,stop); signal(SIGTERM,stop);
    struct MHD_Daemon *daemon=MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD,(uint16_t)port,NULL,NULL,handle,NULL,
        MHD_OPTION_SOCK_ADDR,(struct sockaddr *)&addr,MHD_OPTION_CONNECTION_LIMIT,(unsigned int)64,
        MHD_OPTION_CONNECTION_TIMEOUT,(unsigned int)10,MHD_OPTION_CONNECTION_MEMORY_LIMIT,(size_t)32768,
        MHD_OPTION_NOTIFY_COMPLETED,completed,NULL,MHD_OPTION_END);
    if(!daemon) { fprintf(stderr,"Cannot start HTTP listener\n"); sqlite3_close(maintenance); sqlite3_close(db); return 1; }
    fprintf(stderr,"Webchat listening at http://%s:%lu\n",address,port);
    struct timespec started;
    time_t next_purge=clock_gettime(CLOCK_MONOTONIC,&started)==0?started.tv_sec+60:0;
    while(!stopping) {
        struct timespec now,delay={0,200000000};
        if(maintenance&&clock_gettime(CLOCK_MONOTONIC,&now)==0&&now.tv_sec>=next_purge) {
            purge_history(maintenance,retention_hours);
            next_purge=now.tv_sec+60;
        }
        nanosleep(&delay,NULL);
    }
    MHD_stop_daemon(daemon); sqlite3_close(maintenance); sqlite3_close(db); return 0;
usage:
    fprintf(stderr,"Usage: %s [--bind IPv4] [--port 1-65535] [--db PATH] [--secure-cookie] [--file-quota-mib N] [--retention-hours 6|12|24|48] [--erase-on-start] [--query-users | --delete-user NICK | --erase-now | --clean | --create-registration-url [--base-url ORIGIN] [--reset-nick NICK]]\n",argv[0]); return 1;
}
