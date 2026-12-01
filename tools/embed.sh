#!/bin/sh
set -eu
for pair in 'index_html web/index.html' 'chat_css web/chat.css' 'chat_js web/chat.js'; do
    set -- $pair
    printf 'static const unsigned char %s[] = {\n' "$1"
    od -An -v -tu1 "$2" | awk '{for(i=1;i<=NF;i++) printf "%s,", $i; print ""}'
    printf '};\n'
done
