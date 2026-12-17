# Zeek policy for detection-lab.
#
# Bare `zeek -i` already loads the default base scripts (conn, dns, http, ...).
# This file only makes the logs useful for a short-lived lab:

# DNS over UDP has no FIN, so Zeek ends the "connection" on inactivity. The
# default (1 min) would hold back the last minute of DNS rows from conn.log.
redef udp_inactivity_timeout = 15 sec;

# Flush the ASCII writers regularly so `make report` sees fresh rows
# without having to stop the sensor.
event lab_flush()
    {
    Log::flush(Conn::LOG);
    Log::flush(DNS::LOG);
    Log::flush(HTTP::LOG);
    schedule 10 sec { lab_flush() };
    }

event zeek_init()
    {
    schedule 10 sec { lab_flush() };
    }
