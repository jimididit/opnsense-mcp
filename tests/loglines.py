"""Sample filterlog lines. LINE_TCP_ALLOWED and LINE_UDP_ALLOWED are real lab lines; the rest follow the documented layout."""
# ruff: noqa: E501

LINE_TCP_ALLOWED = " 72,,,3345e04986bd5750d23b77cbbb21271f,em1,match,pass,in,4,0x0,,128,27353,0,DF,6,tcp,52,192.168.71.1,192.168.71.2,54039,443,0,S,3346841709,,65535,,mss;nop;wscale;nop;nop;sackOK"
LINE_UDP_ALLOWED = " 73,,,49484b4b90e87d327015604798f010e9,em0,match,pass,out,4,0xb8,,64,43021,0,none,17,udp,76,192.168.91.128,108.61.73.243,123,123,56"
LINE_V4_BLOCK = " 3,,,0123456789abcdef0123456789abcdef,em0,match,block,in,4,0x0,,64,1,0,none,6,tcp,60,203.0.113.5,192.168.91.128,40000,22,0,S,1,,1,,"
# Built from the read_log.py field order, not lab-confirmed:
LINE_V6_BLOCK = " 5,,,0123456789abcdef0123456789abcdef,em0,match,block,in,6,0x00,0x00000,64,tcp,6,40,2001:db8::1,2001:db8::2,5000,22,0,S,1,,1,,"
LINE_ICMP_BLOCK = " 3,,,0123456789abcdef0123456789abcdef,em0,match,block,in,4,0x0,,64,1,0,none,1,icmp,84,198.51.100.7,192.168.91.128,request,1,1"
# Real lab line (2026-12-13): no rule matched, so rulenr is empty.
LINE_IPOPTION_BLOCK = " ,,,0,em0,ip-option,block,out,6,0x00,0x00000,1,ip,0,36,::,ff02::16,INVALIDOPT"
# Real lab line (2026-12-13): a rule created in the GUI has a UUID rule id.
LINE_USER_RULE_ALLOWED = " 77,,,d191b456-8052-4b5f-83f0-41a3726341f0,em0,match,pass,in,4,0x0,,128,62253,0,DF,6,tcp,52,192.168.91.1,192.168.91.128,54363,8080,0,S,644026227,,65535,,mss;nop;wscale;nop;nop;sackOK"
