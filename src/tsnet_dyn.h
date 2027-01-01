// simplewall
// Dynamic loader ABI for embedded tsnet_bridge.dll (official userspace Tailscale tsnet engine)

#pragma once

#include <stdint.h>
#include <windows.h>

typedef int (__cdecl *PFN_TSNET_START)(const char *state_dir, const char *hostname);
typedef void (__cdecl *PFN_TSNET_STOP)(void);
typedef int (__cdecl *PFN_TSNET_GET_STATE)(char *out_state, int cap_len);
typedef int (__cdecl *PFN_TSNET_START_LOGIN)(char *out_url, int url_cap, int wait_ms);
typedef int (__cdecl *PFN_TSNET_LOGOUT)(void);
typedef int (__cdecl *PFN_TSNET_GET_STATUS_JSON)(char *out_buf, int cap_len);
typedef int (__cdecl *PFN_TSNET_SET_EXIT_NODE)(const char *exit_node_ip);
typedef int64_t (__cdecl *PFN_TSNET_TCP_DIAL)(const char *dst_ip, uint16_t dst_port, int timeout_ms);
typedef int (__cdecl *PFN_TSNET_TCP_READ)(int64_t conn_id, void *buf, int buf_len);
typedef int (__cdecl *PFN_TSNET_TCP_WRITE)(int64_t conn_id, const void *buf, int buf_len);
typedef void (__cdecl *PFN_TSNET_TCP_CLOSE)(int64_t conn_id);
typedef int64_t (__cdecl *PFN_TSNET_UDP_DIAL)(const char *dst_ip, uint16_t dst_port, int timeout_ms);
typedef int (__cdecl *PFN_TSNET_UDP_WRITE)(int64_t udp_id, const void *buf, int buf_len);
typedef int (__cdecl *PFN_TSNET_UDP_READ)(int64_t udp_id, void *buf, int buf_cap, int timeout_ms);
typedef void (__cdecl *PFN_TSNET_UDP_CLOSE)(int64_t udp_id);

typedef struct _TSNET_API
{
	HMODULE hmodule;
	PFN_TSNET_START Start;
	PFN_TSNET_STOP Stop;
	PFN_TSNET_GET_STATE GetState;
	PFN_TSNET_START_LOGIN StartLogin;
	PFN_TSNET_LOGOUT Logout;
	PFN_TSNET_GET_STATUS_JSON GetStatusJson;
	PFN_TSNET_SET_EXIT_NODE SetExitNode;
	PFN_TSNET_TCP_DIAL TcpDial;
	PFN_TSNET_TCP_READ TcpRead;
	PFN_TSNET_TCP_WRITE TcpWrite;
	PFN_TSNET_TCP_CLOSE TcpClose;
	PFN_TSNET_UDP_DIAL UdpDial;
	PFN_TSNET_UDP_WRITE UdpWrite;
	PFN_TSNET_UDP_READ UdpRead;
	PFN_TSNET_UDP_CLOSE UdpClose;
} TSNET_API, *PTSNET_API;
