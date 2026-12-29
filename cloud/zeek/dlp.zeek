# Zeek settings for the DLP lab's flow sensors.
# Writes conn.log (one record per connection) and http.log (the requests inside),
# both as JSON lines so cloud/zeekflows.py can read them directly.
@load base/protocols/conn
@load base/protocols/http

redef LogAscii::use_json = T;
redef Log::default_rotation_interval = 0 secs;   # one growing file per log, never rotated
redef ignore_checksums = T;                       # bridge traffic carries offloaded checksums

# write each connection soon after it goes quiet, so flows appear within seconds
redef tcp_inactivity_timeout = 30 secs;
redef LogAscii::enable_utf_8 = T;
