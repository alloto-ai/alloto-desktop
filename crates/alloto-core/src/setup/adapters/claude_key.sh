
# Claude Desktop runs this file every two minutes to get the key above. It asks
# for the model list again whenever the token below changes, so the token is a
# mark of the current list. The key itself goes in the Authorization header.
# Without a connection the last mark is kept, and the key is given all the same.
# Undo in Alloto puts Claude Desktop back and removes this file.
seen="${0%.sh}.seen"
if list=$(printf 'Authorization: Bearer %s\n' "$key" |
  /usr/bin/curl -q -fsS --connect-timeout 4 --max-time 8 \
    -H @- -H 'anthropic-version: 2023-06-01' "$url" 2>/dev/null) && [ -n "$list" ]; then
  mark=$(printf '%s' "$list" | /usr/bin/cksum | /usr/bin/tr ' ' '-')
  { printf '%s' "$mark" >"$seen"; } 2>/dev/null
else
  mark=$(/bin/cat "$seen" 2>/dev/null)
fi
printf '{"token":"list-%s","headers":%s}\n' "$mark" "$headers"
