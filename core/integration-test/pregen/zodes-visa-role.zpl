# Visa-role Zode netns fixture: see zodes-visa-role.zplc.
#
# zb may use a TCP and a UDP service on zc. zc may use only the services on
# zb named here: two TCP services, a TCP and a UDP service for the test's
# control probes, and NTP, which each of the two may use on the other.
# Nothing lets zb or zc reach the visa service's admin API.

define zode as a device with zpr.adapter.cn.

define Zb as zode with zpr.adapter.cn:zb.
define Zc as zode with zpr.adapter.cn:zc.

define TcpZc as a service with device.zpr.adapter.cn:zc.
define UdpZc as a service with device.zpr.adapter.cn:zc.
define NtpZc as a service with device.zpr.adapter.cn:zc.
define TcpZb as a service with device.zpr.adapter.cn:zb.
define TcpReusedZb as a service with device.zpr.adapter.cn:zb.
define TcpControlZb as a service with device.zpr.adapter.cn:zb.
define UdpControlZb as a service with device.zpr.adapter.cn:zb.
define NtpZb as a service with device.zpr.adapter.cn:zb.

allow Zb to access TcpZc.
allow Zb to access UdpZc.
allow Zb to access NtpZc.
allow Zc to access TcpZb.
allow Zc to access TcpReusedZb.
allow Zc to access TcpControlZb.
allow Zc to access UdpControlZb.
allow Zc to access NtpZb.
