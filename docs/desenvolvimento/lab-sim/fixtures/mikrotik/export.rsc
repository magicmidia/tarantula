# oct/23/2026 09:00:00 by RouterOS 7.15 (simulado)
# software id = SIM0-0000
#
# model = SIM-CHR (sintetico)
# serial number = SIM0000001
/interface bridge
add name=bridge-lan comment="LAN-SIM (sintetico)"
/interface ethernet
set [ find default-name=ether1 ] comment="WAN-SIM" name=ether1-wan
set [ find default-name=ether2 ] name=ether2-lan
/ip pool
add name=pool-lan ranges=198.51.100.100-198.51.100.200
/ip dhcp-server
add address-pool=pool-lan interface=bridge-lan lease-time=1d name=dhcp-lan
/ip address
add address=192.0.2.2/30 comment=wan interface=ether1-wan network=192.0.2.0
add address=198.51.100.1/24 interface=bridge-lan network=198.51.100.0
add address=203.0.113.3/32 interface=lo network=203.0.113.3
/ip dns
set servers=192.0.2.53
/ip firewall filter
add action=accept chain=input comment="ssh de rede de teste" dst-port=22 protocol=tcp src-address=198.51.100.0/24
add action=accept chain=input connection-state=established,related
add action=drop chain=input comment="resto"
/ip firewall nat
add action=masquerade chain=srcnat out-interface=ether1-wan
/ip route
add distance=1 gateway=192.0.2.1
/ip service
set ftp disabled=yes
set telnet disabled=yes
set www disabled=yes
set ssh address=198.51.100.0/24
set api disabled=yes
/ip ssh
set strong-crypto=yes
/snmp
set contact=equipe-teste@sim.tarantula.test enabled=yes location=LABORATORIO-SIMULADO
/system clock
set time-zone-name=UTC
/system identity
set name=SIM-MT-01
/system ntp client
set enabled=yes
/system ntp client servers
add address=192.0.2.123
/user
add group=full name=tsim comment="conta de teste"
