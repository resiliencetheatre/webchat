/* Exercise real dispatch/storage without opening sockets. HTTP transport is e2e.py. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stddef.h>
#include <sys/socket.h>
#include <microhttpd.h>
static struct MHD_Response *capture(size_t,void *,enum MHD_ResponseMemoryMode);
static enum MHD_Result queued(struct MHD_Connection *,unsigned int,struct MHD_Response *);
static const char *lookup(struct MHD_Connection *,enum MHD_ValueKind,const char *);
#define MHD_create_response_from_buffer capture
#define MHD_queue_response queued
#define MHD_lookup_connection_value lookup
#define main daemon_main
#include "../chat.c"
#undef main
#undef MHD_create_response_from_buffer
#undef MHD_queue_response
#undef MHD_lookup_connection_value
static char output[500000];
static unsigned status_code;
static const char *session_token,*query;
static int custom_header=1;
static struct MHD_Response *capture(size_t n,void *data,enum MHD_ResponseMemoryMode mode) {
    assert(n<sizeof output); memcpy(output,data,n); output[n]=0;
    return MHD_create_response_from_buffer(n,data,mode);
}
static enum MHD_Result queued(struct MHD_Connection *c,unsigned code,struct MHD_Response *r) { (void)c; (void)r; status_code=code; return MHD_YES; }
static const char *lookup(struct MHD_Connection *c,enum MHD_ValueKind kind,const char *key) {
    (void)c;
    if(kind==MHD_COOKIE_KIND) return session_token;
    if(kind==MHD_GET_ARGUMENT_KIND) return !strcmp(key,"after")?query:NULL;
    if(kind==MHD_HEADER_KIND&&!strcmp(key,"X-Webchat")) return custom_header?"1":NULL;
    if(kind==MHD_HEADER_KIND&&!strcmp(key,"Content-Type")) return "application/x-www-form-urlencoded";
    return NULL;
}
static void request(const char *path,const char *method,const char *body,unsigned expected) {
    void *ctx=NULL; size_t size=0;
    assert(handle(NULL,NULL,path,method,"HTTP/1.1",NULL,&size,&ctx)==MHD_YES);
    if(body) { size=strlen(body); assert(handle(NULL,NULL,path,method,"HTTP/1.1",body,&size,&ctx)==MHD_YES); }
    assert(handle(NULL,NULL,path,method,"HTTP/1.1",NULL,&size,&ctx)==MHD_YES);
    completed(NULL,NULL,&ctx,MHD_REQUEST_TERMINATED_COMPLETED_OK);
    if(status_code!=expected) fprintf(stderr,"%s: expected %u got %u %s\n",path,expected,status_code,output);
    assert(status_code==expected);
}
int main(void) {
    assert(sqlite3_open(":memory:",&db)==SQLITE_OK); assert(initialize_database());
    request("/api/session","GET",NULL,401);
    request("/api/participants","GET",NULL,401);
    request("/api/messages","POST","text=no&client_message_id=a",401);
    request("/api/session","POST","nick=Alice",400);
    assert(sql("INSERT INTO participants(nick,credential) VALUES('Alice',zeroblob(96)),('Bob',zeroblob(96));"));
    char token[65]; assert(random_token(token)); unsigned char hash[32]; digest(token,hash);
    sqlite3_stmt *st=prepare("INSERT INTO sessions(digest,participant_id,expires) VALUES(?,1,unixepoch()+60)");
    assert(st); sqlite3_bind_blob(st,1,hash,32,SQLITE_TRANSIENT); assert(sqlite3_step(st)==SQLITE_DONE); sqlite3_finalize(st);
    session_token=token;
    request("/api/session","GET",NULL,200);
    request("/api/participants","GET",NULL,200);
    assert(!strcmp(output,"[{\"id\":\"1\",\"nick\":\"Alice\"},{\"id\":\"2\",\"nick\":\"Bob\"}]"));
    request("/api/participants","POST","nick=Mallory",405);
    request("/api/messages","POST","text=%3Cscript%3E%22%0A%F0%9F%90%A7&client_message_id=one",200);
    assert(strstr(output,"<script>\\\"\\u000a"));
    char original[4096]; strcpy(original,output);
    request("/api/messages","POST","text=%3Cscript%3E%22%0A%F0%9F%90%A7&client_message_id=one",200); assert(!strcmp(original,output));
    request("/api/messages","POST","text=other&client_message_id=one",409);
    request("/api/messages","POST","text=%C0%80&client_message_id=bad",400);
    request("/api/messages","POST","text=%ED%A0%80&client_message_id=bad",400);
    request("/api/messages","POST","text=%F4%90%80%80&client_message_id=bad",400);
    request("/api/messages","POST","text=%&client_message_id=bad",400);
    request("/api/messages","POST","text=a&text=b&client_message_id=bad",400);
    request("/api/messages","POST","text=++&client_message_id=bad",400);
    request("/api/messages","POST","text=a&client_message_id=bad&sender=x",400);
    custom_header=0; request("/api/messages","POST","text=a&client_message_id=bad",403); custom_header=1;
    query="9223372036854775808"; request("/api/messages","GET",NULL,400);
    query="-1"; request("/api/messages","GET",NULL,400);
    query="0";
    for(int i=0;i<125;i++) { char b[100]; snprintf(b,sizeof b,"text=hello%d&client_message_id=p%d",i,i); request("/api/messages","POST",b,200); }
    request("/api/messages","GET",NULL,200); assert(strstr(output,"\"id\":\"51\"")); assert(!strstr(output,"\"id\":\"52\""));
    query="51"; request("/api/messages","GET",NULL,200); assert(strstr(output,"\"id\":\"101\""));
    query="101"; request("/api/messages","GET",NULL,200); assert(strstr(output,"\"id\":\"127\""));
    query="127"; request("/api/messages","GET",NULL,200); assert(!strcmp(output,"[]"));
    query=NULL; request("/api/messages","GET",NULL,200); assert(strstr(output,"\"id\":\"78\"")); assert(!strstr(output,"\"id\":\"77\""));
    char large[2200]; memset(large,'a',sizeof large); strcpy(large,"text="); memset(large+5,'a',2050); strcpy(large+2055,"&client_message_id=large");
    request("/api/messages","POST",large,400);
    request("/","GET",NULL,200); assert(strstr(output,"Local chat"));
    request("/other","GET",NULL,404);
    sqlite3_close(db);
    puts("PASS: in-process dispatch, sessions, collision, validation, JSON escaping, retry conflicts and cursor pagination");
    return 0;
}
