// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * osmo_ble_cli.c — Zero-dependency DJI Goggles 3 native BLE CLI for DJI Osmo Action 6.
 *
 * Uses raw Linux AF_BLUETOOTH sockets (BTPROTO_HCI + BTPROTO_L2CAP ATT CID 4) over hci0.
 * Zero BlueZ D-Bus, GLib, or libbluetooth dependencies.
 *
 * Commands:
 *   osmo_action_cli probe
 *   osmo_action_cli scan [seconds]
 *   osmo_action_cli pair   <AA:BB:CC:DD:EE:FF>
 *   osmo_action_cli start  [MAC]
 *   osmo_action_cli stop   [MAC]
 *   osmo_action_cli toggle [MAC]
 *   osmo_action_cli status [MAC]
 *   osmo_action_cli wake   [MAC]
 *   osmo_action_cli sleep  [MAC]
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "tg_contract.h"
#include "tg_status.h"
#include "osmo_logic.h"

/* ---- Minimal Linux Kernel Bluetooth ABI (no libbluetooth-dev needed) ---- */
#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif
#define BTPROTO_L2CAP 0
#define BTPROTO_HCI   1
#define SOL_BLUETOOTH 274
#define SOL_HCI       0
#define HCI_FILTER    2
#define BT_SECURITY   4
#define BT_SECURITY_LOW 1

#define BDADDR_LE_PUBLIC 1
#define BDADDR_LE_RANDOM 2
#define ATT_CID          4

#define HCI_COMMAND_PKT 0x01
#define HCI_EVENT_PKT   0x04
#define EVT_LE_META     0x3E
#define EVT_LE_CONN_CMP 0x01
#define EVT_LE_ADV_RPT  0x02
#define EVT_LE_ENH_CONN 0x0A

#define OGF_LINK_CTL    0x01
#define OCF_DISCONNECT  0x0006

#define OGF_LE_CTL      0x08
#define OCF_LE_SET_ADV_PARAMS 0x0006
#define OCF_LE_SET_ADV_DATA   0x0008
#define OCF_LE_SET_ADV_ENABLE 0x000A
#define OCF_LE_SET_SCAN_PARAM 0x000B
#define OCF_LE_SET_SCAN_EN    0x000C
#define OCF_LE_CREATE_CONN    0x000D
#define OCF_LE_CREATE_CANCEL  0x000E

#define HCIDEVUP      _IOW('H', 201, int)
#define HCIGETDEVINFO _IOR('H', 211, int)
#define HCI_FLAG_UP   (1u << 0)

typedef struct { uint8_t b[6]; } __attribute__((packed)) bdaddr_t;

struct sockaddr_hci {
    sa_family_t hci_family;
    uint16_t    hci_dev;
    uint16_t    hci_channel;
};

struct sockaddr_l2 {
    sa_family_t l2_family;
    uint16_t    l2_psm;
    bdaddr_t    l2_bdaddr;
    uint16_t    l2_cid;
    uint8_t     l2_bdaddr_type;
};

struct bt_security {
    uint8_t level;
    uint8_t key_size;
};

struct hci_filter {
    uint32_t type_mask;
    uint32_t event_mask[2];
    uint16_t opcode;
};

struct hci_dev_info_min {
    uint16_t dev_id;
    char     name[8];
    bdaddr_t bdaddr;
    uint32_t flags;
    uint8_t  pad[64];
};

/* ATT Opcodes */
#define ATT_OP_ERROR_RSP           0x01
#define ATT_OP_MTU_REQ             0x02
#define ATT_OP_MTU_RSP             0x03
#define ATT_OP_FIND_INFO_REQ       0x04
#define ATT_OP_FIND_INFO_RSP       0x05
#define ATT_OP_READ_BY_TYPE_REQ    0x08
#define ATT_OP_READ_BY_TYPE_RSP    0x09
#define ATT_OP_READ_BY_GRP_REQ     0x10
#define ATT_OP_READ_BY_GRP_RSP     0x11
#define ATT_OP_WRITE_REQ           0x12
#define ATT_OP_WRITE_RSP           0x13
#define ATT_OP_HANDLE_VALUE_NTF    0x1B
#define ATT_OP_WRITE_CMD           0x52

static char g_cfg_path[256];
static char g_run_dir[256];
static char g_status_path[300];
static char g_attach_pid[300];
static char g_attach_log[300];
static char g_hci_lock[300];

static void init_paths(void)
{
    const char *mod = getenv("TG_MOD_ID");
    const char *cfg = getenv("TG_CONFIG_FILE");
    const char *rroot = getenv("TG_RUN_ROOT");
    osmo_resolve_config_path(mod, cfg, TG_PATH_CONFIG, g_cfg_path, sizeof g_cfg_path);

    if (rroot && *rroot) snprintf(g_run_dir, sizeof g_run_dir, "%s/osmo_action", rroot);
    else snprintf(g_run_dir, sizeof g_run_dir, "%s/osmo_action", TG_PATH_RUN);
    mkdir(g_run_dir, 0771);
    snprintf(g_status_path, sizeof g_status_path, "%s/%s", g_run_dir, TG_HOME_STATUS);
    snprintf(g_attach_pid, sizeof g_attach_pid, "%s/hciattach.pid", g_run_dir);
    snprintf(g_attach_log, sizeof g_attach_log, "%s/hciattach.log", g_run_dir);
    snprintf(g_hci_lock, sizeof g_hci_lock, "%s/hci.lock", g_run_dir);
}

static void publish_home_status(const char *tone, const char *val, const char *detail, const char *shortv)
{
    char buf[TG_HOME_STATUS_MAX];
    int n = snprintf(buf, sizeof buf,
                     "tone=%s\nvalue=%s\ndetail=%s\nshort=%s\npill=devices %s -\n",
                     tone, val, detail, shortv, tone);
    if (n > 0 && (size_t)n < sizeof buf)
        tg_status_store(g_status_path, buf);
}

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

#define TG_BT_MOD_BT      "/system/lib/modules/bluetooth.ko"
#define TG_BT_MOD_UART    "/system/lib/modules/hci_uart.ko"
#define TG_BT_MOD_SPRD    "/system/lib/modules/sprdbt_tty.ko"
#define TG_BT_TTY         "/dev/ttyBT0"
#define TG_BT_TTY_BAUD    "3000000"
#define TG_BT_SYS_HCI0    "/sys/class/bluetooth/hci0"
/* Runtime state files live strictly inside $TG_RUN_ROOT/osmo_action (g_run_dir). */

static void run_btmgmt_le_on(void)
{
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
        for (int fd = 3; fd < 256; fd++) close(fd);
        execl("/system/xbin/btmgmt", "btmgmt", "le", "on", (char *)NULL);
        execl("/system/bin/btmgmt", "btmgmt", "le", "on", (char *)NULL);
        execlp("btmgmt", "btmgmt", "le", "on", (char *)NULL);
        _exit(127);
    }
    waitpid(pid, NULL, 0);
}

static int wait_for_path(const char *path, int max_ms)
{
    for (int ms = 0; ms < max_ms; ms += 50) {
        if (access(path, F_OK) == 0) return 0;
        usleep(50000);
    }
    return access(path, F_OK) == 0 ? 0 : -1;
}

static int run_insmod(const char *ko_path)
{
    if (access(ko_path, F_OK) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
        for (int fd = 3; fd < 256; fd++) close(fd);
        execl("/system/bin/insmod", "insmod", ko_path, (char *)NULL);
        execlp("insmod", "insmod", ko_path, (char *)NULL);
        _exit(127);
    }
    int st = 1;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

static int hciattach_alive(void)
{
    int fd = open(g_attach_pid, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[24] = "";
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    int pid = n > 0 ? atoi(buf) : 0;
    return pid > 1 && (kill((pid_t)pid, 0) == 0 || errno == EPERM);
}

/* Detached background hciattach for Unisoc UWE5622 (closes all inherited fds so caller pipes never hang). */
static int start_hciattach_daemon(void)
{
    if (hciattach_alive()) return 0;
    int pfd[2];
    if (pipe(pfd) < 0) return -1;

    pid_t c1 = fork();
    if (c1 < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (c1 == 0) {
        setsid();
        pid_t c2 = fork();
        if (c2 != 0) {
            if (c2 > 0) (void)!write(pfd[1], &c2, sizeof c2);
            _exit(0);
        }
        int nul = open("/dev/null", O_RDONLY);
        int log = open(g_attach_log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (nul >= 0) dup2(nul, 0);
        if (log >= 0) { dup2(log, 1); dup2(log, 2); }
        for (int fd = 3; fd < 1024; fd++) close(fd);
        sigset_t empty;
        sigemptyset(&empty);
        sigprocmask(SIG_SETMASK, &empty, NULL);
        execl("/system/bin/hciattach", "hciattach", "-n", TG_BT_TTY, "sprd", TG_BT_TTY_BAUD, (char *)NULL);
        execlp("hciattach", "hciattach", "-n", TG_BT_TTY, "sprd", TG_BT_TTY_BAUD, (char *)NULL);
        _exit(127);
    }
    waitpid(c1, NULL, 0);
    close(pfd[1]);
    pid_t daemon_pid = -1;
    if (read(pfd[0], &daemon_pid, sizeof daemon_pid) != (ssize_t)sizeof daemon_pid)
        daemon_pid = -1;
    close(pfd[0]);
    if (daemon_pid <= 0) return -1;

    int fd = open(g_attach_pid, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd >= 0) {
        char buf[24];
        int n = snprintf(buf, sizeof buf, "%d\n", (int)daemon_pid);
        if (n > 0) (void)!write(fd, buf, (size_t)n);
        close(fd);
    }
    return 0;
}

/* Bring up DJI Goggles 3 Unisoc UWE5622 Bluetooth chip (sprdbt_tty.ko + hciattach /dev/ttyBT0 sprd 3000000). */
static void ensure_g3_bt_hardware(void)
{
    if (access(TG_BT_SYS_HCI0, F_OK) == 0) return;

    if (access("/sys/module/bluetooth", F_OK) != 0 && access(TG_BT_MOD_BT, F_OK) == 0)
        (void)run_insmod(TG_BT_MOD_BT);
    if (access("/sys/module/hci_uart", F_OK) != 0 && access(TG_BT_MOD_UART, F_OK) == 0)
        (void)run_insmod(TG_BT_MOD_UART);
    if (access(TG_BT_TTY, F_OK) != 0 && access(TG_BT_MOD_SPRD, F_OK) == 0) {
        (void)run_insmod(TG_BT_MOD_SPRD);
        (void)wait_for_path(TG_BT_TTY, 2500);
    }
    if (access(TG_BT_TTY, F_OK) == 0 && access(TG_BT_SYS_HCI0, F_OK) != 0) {
        if (start_hciattach_daemon() == 0) {
            (void)wait_for_path(TG_BT_SYS_HCI0, 10000);
            usleep(250000);
        }
    }
}

static int hci_check_and_up(int dev_id, int auto_up, uint8_t local_mac_be[6], int *out_up)
{
    if (out_up) *out_up = 0;
    if (auto_up && dev_id == 0) ensure_g3_bt_hardware();

    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) return -1;

    struct hci_dev_info_min di;
    memset(&di, 0, sizeof di);
    di.dev_id = (uint16_t)dev_id;
    if (ioctl(fd, HCIGETDEVINFO, &di) < 0) {
        close(fd);
        return -2; /* no hci0 device */
    }
    if (!(di.flags & HCI_FLAG_UP) && auto_up) {
        for (int tries = 0; tries < 6; tries++) {
            if (ioctl(fd, HCIDEVUP, dev_id) == 0 || errno == EALREADY) {
                usleep(250000);
                memset(&di, 0, sizeof di);
                di.dev_id = (uint16_t)dev_id;
                if (ioctl(fd, HCIGETDEVINFO, &di) == 0 && (di.flags & HCI_FLAG_UP))
                    break;
            } else {
                usleep(250000);
            }
        }
    }
    if (out_up) *out_up = (di.flags & HCI_FLAG_UP) ? 1 : 0;
    if (local_mac_be) {
        for (int i = 0; i < 6; i++) local_mac_be[i] = di.bdaddr.b[5 - i];
    }
    close(fd);
    if (auto_up && (di.flags & HCI_FLAG_UP)) run_btmgmt_le_on();
    return 0;
}

static int hci_open(int dev_id, int auto_up, uint8_t local_mac_be[6])
{
    int is_up = 0;
    int st = hci_check_and_up(dev_id, auto_up, local_mac_be, &is_up);
    if (st < 0 || !is_up) return -1;

    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) return -1;

    struct sockaddr_hci sa;
    memset(&sa, 0, sizeof sa);
    sa.hci_family = AF_BLUETOOTH;
    sa.hci_dev = (uint16_t)dev_id;
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int hci_send_cmd(int fd, uint16_t ogf, uint16_t ocf, const uint8_t *params, uint8_t plen)
{
    uint8_t pkt[260];
    const uint16_t opcode = (uint16_t)((ogf << 10) | ocf);
    pkt[0] = HCI_COMMAND_PKT;
    pkt[1] = (uint8_t)(opcode & 0xFFu);
    pkt[2] = (uint8_t)(opcode >> 8);
    pkt[3] = plen;
    if (plen && params) memcpy(pkt + 4, params, plen);
    return write(fd, pkt, (size_t)(4 + plen)) == (ssize_t)(4 + plen) ? 0 : -1;
}

static int cmd_probe(int dev_id, int auto_up)
{
    uint8_t mac_be[6] = {0};
    int is_up = 0;
    int st = hci_check_and_up(dev_id, auto_up, mac_be, &is_up);
    int has_sysfs = access(TG_BT_SYS_HCI0, F_OK) == 0 ? 1 : 0;
    int has_bt_mod = access("/sys/module/bluetooth", F_OK) == 0 ? 1 : 0;
    int has_tty = access(TG_BT_TTY, F_OK) == 0 ? 1 : 0;
    int has_attach = hciattach_alive();
    char mac_s[18];
    osmo_mac_fmt_be(mac_be, mac_s);

    const char *state = st == 0 ? (is_up ? "up" : "down") : "missing";
    printf("PROBE hci0=%s mac=%s sysfs=%d ttyBT0=%d attach=%d bt_mod=%d\n",
           state, mac_s, has_sysfs, has_tty, has_attach, has_bt_mod);
    if (st == 0 && is_up) {
        printf("OK msg=hci0 UP (%s)\n", mac_s);
        return 0;
    }
    printf("ERR no_hci0 hci0=%s ttyBT0=%d attach=%d bt_mod=%d\n",
           state, has_tty, has_attach, has_bt_mod);
    return 1;
}

static int cmd_scan(int dev_id, int auto_up, int seconds)
{
    uint8_t local_mac[6];
    int fd = hci_open(dev_id, auto_up, local_mac);
    if (fd < 0) {
        printf("ERR no_hci0 Bluetooth adapter hci0 offline\n");
        return 1;
    }

    struct hci_filter flt;
    memset(&flt, 0, sizeof flt);
    flt.type_mask = 1u << HCI_EVENT_PKT;
    flt.event_mask[0] = 0xFFFFFFFFu;
    flt.event_mask[1] = 0xFFFFFFFFu;
    setsockopt(fd, SOL_HCI, HCI_FILTER, &flt, sizeof flt);

    const uint8_t scan_param[7] = { 0x01, 0x50, 0x00, 0x30, 0x00, 0x00, 0x00 }; /* active, 50ms/30ms, public */
    const uint8_t scan_on[2]    = { 0x01, 0x00 };
    const uint8_t scan_off[2]   = { 0x00, 0x00 };
    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_SCAN_EN, scan_off, sizeof scan_off);
    usleep(50000);
    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_SCAN_PARAM, scan_param, sizeof scan_param);
    usleep(50000);
    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_SCAN_EN, scan_on, sizeof scan_on);

    const int64_t end = now_ms() + (int64_t)seconds * 1000;
    struct { uint8_t mac_le[6]; int rssi; uint8_t model; char name[48]; bool is_dji; } found[24];
    int nfound = 0;

    while (now_ms() < end) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 200) <= 0) continue;
        uint8_t buf[512];
        ssize_t r = read(fd, buf, sizeof buf);
        if (r < 14 || buf[0] != HCI_EVENT_PKT || buf[1] != EVT_LE_META || buf[3] != EVT_LE_ADV_RPT) continue;

        const uint8_t *mac_le = buf + 7;
        const uint8_t dlen = buf[13];
        if (14 + dlen > r) continue;
        const uint8_t *ad = buf + 14;
        int8_t rssi = (14 + dlen < r) ? (int8_t)buf[14 + dlen] : 0;

        char name[48] = "";
        uint8_t model = 0;
        bool is_dji = false;
        for (int i = 0; i + 1 < dlen; ) {
            uint8_t alen = ad[i];
            if (!alen || i + 1 + alen > dlen) break;
            uint8_t atype = ad[i + 1];
            const uint8_t *aval = ad + i + 2;
            uint8_t vlen = (uint8_t)(alen - 1);
            if ((atype == 0x08 || atype == 0x09) && vlen > 0) {
                size_t cp = vlen < sizeof name - 1 ? vlen : sizeof name - 1;
                memcpy(name, aval, cp);
                name[cp] = 0;
            } else if (atype == 0xFF) {
                if (osmo_detect_mfr_advert(aval, vlen, &model)) is_dji = true;
            }
            i += 1 + alen;
        }
        if (!is_dji && name[0]) {
            if (strstr(name, "Osmo") || strstr(name, "Action") || strstr(name, "DJI"))
                is_dji = true;
        }

        int idx = -1;
        for (int j = 0; j < nfound; j++) {
            if (!memcmp(found[j].mac_le, mac_le, 6)) { idx = j; break; }
        }
        if (idx >= 0) {
            if (is_dji) found[idx].is_dji = true;
            if (model) found[idx].model = model;
            if (name[0] && !found[idx].name[0]) snprintf(found[idx].name, sizeof found[idx].name, "%s", name);
            if (rssi < 0) found[idx].rssi = (int)rssi;
        } else if (is_dji && nfound < 24) {
            memset(&found[nfound], 0, sizeof found[nfound]);
            memcpy(found[nfound].mac_le, mac_le, 6);
            found[nfound].rssi = (int)rssi;
            found[nfound].model = model;
            found[nfound].is_dji = true;
            if (name[0]) snprintf(found[nfound].name, sizeof found[nfound].name, "%s", name);
            nfound++;
        }
    }

    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_SCAN_EN, scan_off, sizeof scan_off);
    close(fd);

    for (int j = 0; j < nfound; j++) {
        char mac_s[18];
        osmo_mac_fmt_le(found[j].mac_le, mac_s);
        for (char *q = found[j].name; *q; q++) if (*q == '|' || *q == '\n' || *q == '\r') *q = ' ';
        printf("CAM %s|%d|0x%02X|%s|%s\n",
               mac_s, found[j].rssi, found[j].model,
               osmo_model_name(found[j].model),
               found[j].name[0] ? found[j].name : "DJI Camera");
    }
    printf("OK msg=Found %d DJI camera(s)\n", nfound);
    return 0;
}

static int do_wake_adv(int dev_id, int auto_up, const char *mac_str, int dur_ms)
{
    uint8_t cam_le[6];
    if (!osmo_mac_parse(mac_str, NULL, cam_le)) return -2;
    int fd = hci_open(dev_id, auto_up, NULL);
    if (fd < 0) return -1;

    uint8_t adv_params[15] = {
        0x20, 0x00, 0x40, 0x00,
        0x03, /* ADV_NONCONN_IND */
        0x00, /* PUBLIC address — required by Osmo Action 5 Pro / 6! */
        0x00, 0,0,0,0,0,0, 0x07, 0x00
    };
    uint8_t adv_data[32];
    memset(adv_data, 0, sizeof adv_data);
    adv_data[0] = osmo_build_wake_advert(cam_le, adv_data + 1);
    const uint8_t on[1] = { 1 }, off[1] = { 0 };

    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_ADV_PARAMS, adv_params, sizeof adv_params);
    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_ADV_DATA, adv_data, sizeof adv_data);
    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_ADV_ENABLE, on, 1);
    usleep((useconds_t)dur_ms * 1000u);
    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_ADV_ENABLE, off, 1);
    close(fd);
    usleep(350000);
    return 0;
}

typedef struct {
    int      fd;
    int      hci_fd;
    uint16_t hci_handle;
    uint16_t mtu;
    uint16_t h_fff4;
    uint16_t h_fff4_cccd;
    uint16_t h_fff5;
    uint16_t seq;
    uint32_t dev_id;
    uint8_t  local_mac_be[6];
    uint8_t  rx_buf[512];
    uint16_t rx_len;
} att_ctx_t;

static void att_close(att_ctx_t *c)
{
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
    if (c->hci_fd >= 0) {
        if (c->hci_handle) {
            uint8_t disc[3] = {
                (uint8_t)(c->hci_handle & 0xFFu),
                (uint8_t)((c->hci_handle >> 8) & 0x0Fu),
                0x13u /* Remote User Terminated Connection */
            };
            (void)hci_send_cmd(c->hci_fd, OGF_LINK_CTL, OCF_DISCONNECT, disc, sizeof disc);
            usleep(120000);
            c->hci_handle = 0;
        }
        close(c->hci_fd);
        c->hci_fd = -1;
    }
}

/* Pre-establish the LE ACL link using legacy HCI LE Create Connection (0x08|0x000D).
 * On DJI Goggles 3 (Linux 5.4 + Unisoc Marlin3Lite), Linux's l2cap_chan_connect() sends
 * BT 5.0 Extended Scan (0x08|0x0041) which Marlin3Lite rejects with 0x0C Command Disallowed;
 * once the ACL handle exists via 0x08|0x000D, L2CAP ATT attaches to it immediately! */
static int hci_le_create_conn(int dev_id, int auto_up, const uint8_t dst_le[6],
                              uint8_t peer_type, int timeout_ms,
                              int *out_hfd, uint16_t *out_handle)
{
    *out_hfd = -1;
    *out_handle = 0;
    int hfd = hci_open(dev_id, auto_up, NULL);
    if (hfd < 0) return -1;

    struct hci_filter flt;
    memset(&flt, 0, sizeof flt);
    flt.type_mask = 1u << HCI_EVENT_PKT;
    flt.event_mask[0] = 0xFFFFFFFFu;
    flt.event_mask[1] = 0xFFFFFFFFu;
    setsockopt(hfd, SOL_HCI, HCI_FILTER, &flt, sizeof flt);

    /* Ensure any stale LE scan is stopped cleanly before initiating connection */
    const uint8_t scan_off[2] = { 0x00, 0x00 };
    (void)hci_send_cmd(hfd, OGF_LE_CTL, OCF_LE_SET_SCAN_EN, scan_off, sizeof scan_off);
    usleep(40000);

    uint8_t params[25] = {
        0x60, 0x00,       /* scan interval 60 ms */
        0x30, 0x00,       /* scan window 30 ms */
        0x00,             /* direct peer (no whitelist) */
        peer_type,        /* 0x00 = Public, 0x01 = Random */
        dst_le[0], dst_le[1], dst_le[2], dst_le[3], dst_le[4], dst_le[5],
        0x00,             /* own addr = Public */
        0x0F, 0x00,       /* min conn interval 18.75 ms */
        0x18, 0x00,       /* max conn interval 30 ms */
        0x00, 0x00,       /* latency 0 */
        0xC8, 0x00,       /* supervision timeout 2000 ms */
        0x01, 0x00,
        0x01, 0x00
    };
    if (hci_send_cmd(hfd, OGF_LE_CTL, OCF_LE_CREATE_CONN, params, sizeof params) < 0) {
        close(hfd);
        return -1;
    }

    int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end) {
        int rem = (int)(end - now_ms());
        struct pollfd p = { .fd = hfd, .events = POLLIN };
        if (poll(&p, 1, rem > 200 ? 200 : (rem > 0 ? rem : 1)) <= 0) continue;
        uint8_t buf[256];
        ssize_t r = read(hfd, buf, sizeof buf);
        if (r < 7 || buf[0] != HCI_EVENT_PKT) continue;
        if (buf[1] == EVT_LE_META && (buf[3] == EVT_LE_CONN_CMP || buf[3] == EVT_LE_ENH_CONN)) {
            if (buf[4] == 0x00) {
                *out_handle = (uint16_t)((buf[5] | ((uint16_t)buf[6] << 8)) & 0x0FFFu);
                *out_hfd = hfd;
                usleep(120000);
                return 0;
            }
            close(hfd);
            return -1;
        }
    }
    (void)hci_send_cmd(hfd, OGF_LE_CTL, OCF_LE_CREATE_CANCEL, NULL, 0);
    usleep(50000);
    close(hfd);
    return -1;
}

static int l2cap_open_att(const bdaddr_t *dst_le, uint8_t bdaddr_type)
{
    int fd = socket(AF_BLUETOOTH, SOCK_SEQPACKET | SOCK_CLOEXEC, BTPROTO_L2CAP);
    if (fd < 0) return -1;

    struct sockaddr_l2 loc;
    memset(&loc, 0, sizeof loc);
    loc.l2_family = AF_BLUETOOTH;
    loc.l2_cid = ATT_CID;
    loc.l2_bdaddr_type = BDADDR_LE_PUBLIC;
    if (bind(fd, (struct sockaddr *)&loc, sizeof loc) < 0) { close(fd); return -1; }

    struct bt_security sec = { .level = BT_SECURITY_LOW, .key_size = 0 };
    setsockopt(fd, SOL_BLUETOOTH, BT_SECURITY, &sec, sizeof sec);

    struct sockaddr_l2 rem;
    memset(&rem, 0, sizeof rem);
    rem.l2_family = AF_BLUETOOTH;
    rem.l2_cid = ATT_CID;
    rem.l2_bdaddr = *dst_le;
    rem.l2_bdaddr_type = bdaddr_type;
    if (connect(fd, (struct sockaddr *)&rem, sizeof rem) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int att_connect(att_ctx_t *c, int dev_id, int auto_up, const char *mac_str)
{
    memset(c, 0, sizeof *c);
    c->fd = -1;
    c->hci_fd = -1;
    c->mtu = 23;
    c->seq = 1;
    bdaddr_t dst_le;
    if (!osmo_mac_parse(mac_str, NULL, dst_le.b)) return -2;

    int is_up = 0;
    if (hci_check_and_up(dev_id, auto_up, c->local_mac_be, &is_up) < 0 || !is_up)
        return -3; /* no_hci0 */
    c->dev_id = osmo_device_id_from_mac(c->local_mac_be);

    /* Try PUBLIC address first (Osmo Action 4/5 Pro/6), then RANDOM with a fresh socket */
    const uint8_t types[2][2] = {
        { 0x00u, BDADDR_LE_PUBLIC },
        { 0x01u, BDADDR_LE_RANDOM },
    };
    for (int t = 0; t < 2; t++) {
        int hfd = -1;
        uint16_t handle = 0;
        if (hci_le_create_conn(dev_id, 0, dst_le.b, types[t][0], 4000, &hfd, &handle) == 0) {
            int lfd = l2cap_open_att(&dst_le, types[t][1]);
            if (lfd >= 0) {
                c->hci_fd = hfd;
                c->hci_handle = handle;
                c->fd = lfd;
                return 0;
            }
            /* Cleanly drop the ACL link if L2CAP attach failed */
            c->hci_fd = hfd;
            c->hci_handle = handle;
            att_close(c);
        } else {
            /* Fallback: try direct kernel L2CAP connect (e.g. non-Marlin desktop adapter) */
            int lfd = l2cap_open_att(&dst_le, types[t][1]);
            if (lfd >= 0) {
                c->fd = lfd;
                return 0;
            }
        }
    }
    return -1;
}

static int att_xfer(att_ctx_t *c, const uint8_t *req, size_t rlen, uint8_t *rsp, size_t rcap, int timeout_ms)
{
    if (write(c->fd, req, rlen) != (ssize_t)rlen) return -1;
    const int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end) {
        struct pollfd p = { .fd = c->fd, .events = POLLIN };
        if (poll(&p, 1, 200) <= 0) continue;
        ssize_t n = read(c->fd, rsp, rcap);
        if (n <= 0) return -1;
        if (rsp[0] == ATT_OP_HANDLE_VALUE_NTF) continue;
        return (int)n;
    }
    return -1;
}

static int att_discover_fff0(att_ctx_t *c)
{
    uint8_t rsp[256];
    const uint8_t mtu_req[3] = { ATT_OP_MTU_REQ, 247, 0 };
    int n = att_xfer(c, mtu_req, sizeof mtu_req, rsp, sizeof rsp, 2500);
    if (n >= 3 && rsp[0] == ATT_OP_MTU_RSP) {
        uint16_t m = osmo_rd16(rsp + 1);
        if (m >= 23 && m <= 247) c->mtu = m;
    }

    uint16_t svc_start = 0, svc_end = 0;
    for (uint32_t h = 0x0001; h <= 0xFFFFu && !svc_start; ) {
        uint8_t req[7] = { ATT_OP_READ_BY_GRP_REQ, (uint8_t)h, (uint8_t)(h >> 8), 0xFF, 0xFF, 0x00, 0x28 };
        n = att_xfer(c, req, sizeof req, rsp, sizeof rsp, 2500);
        if (n < 2 || rsp[0] != ATT_OP_READ_BY_GRP_RSP) break;
        uint8_t item_len = rsp[1];
        uint32_t last = h;
        for (int off = 2; off + item_len <= n; off += item_len) {
            uint16_t s = osmo_rd16(rsp + off), e = osmo_rd16(rsp + off + 2);
            last = e;
            if (item_len == 6 && osmo_rd16(rsp + off + 4) == OSMO_GATT_SVC_UUID16) {
                svc_start = s; svc_end = e; break;
            }
        }
        if (last >= 0xFFFFu) break;
        h = last + 1u;
    }
    if (!svc_start) return -1;

    for (uint16_t h = svc_start; h <= svc_end; ) {
        uint8_t req[7] = { ATT_OP_READ_BY_TYPE_REQ, (uint8_t)h, (uint8_t)(h >> 8),
                           (uint8_t)svc_end, (uint8_t)(svc_end >> 8), 0x03, 0x28 };
        n = att_xfer(c, req, sizeof req, rsp, sizeof rsp, 2500);
        if (n < 2 || rsp[0] != ATT_OP_READ_BY_TYPE_RSP) break;
        uint8_t item_len = rsp[1];
        uint16_t last = h;
        for (int off = 2; off + item_len <= n; off += item_len) {
            uint16_t decl = osmo_rd16(rsp + off);
            uint16_t valh = osmo_rd16(rsp + off + 3);
            last = decl;
            if (item_len == 7) {
                uint16_t uuid = osmo_rd16(rsp + off + 5);
                if (uuid == OSMO_GATT_NOTIFY_UUID16) c->h_fff4 = valh;
                if (uuid == OSMO_GATT_WRITE_UUID16)  c->h_fff5 = valh;
            }
        }
        if (last >= svc_end) break;
        h = (uint16_t)(last + 1);
    }
    if (!c->h_fff4 || !c->h_fff5) return -1;

    for (uint16_t h = (uint16_t)(c->h_fff4 + 1); h <= svc_end && !c->h_fff4_cccd; ) {
        uint8_t req[5] = { ATT_OP_FIND_INFO_REQ, (uint8_t)h, (uint8_t)(h >> 8), (uint8_t)svc_end, (uint8_t)(svc_end >> 8) };
        n = att_xfer(c, req, sizeof req, rsp, sizeof rsp, 2500);
        if (n < 2 || rsp[0] != ATT_OP_FIND_INFO_RSP) break;
        uint8_t step = rsp[1] == 1 ? 4 : 18;
        uint16_t last = h;
        for (int off = 2; off + step <= n; off += step) {
            uint16_t dh = osmo_rd16(rsp + off);
            last = dh;
            if (rsp[1] == 1 && osmo_rd16(rsp + off + 2) == OSMO_GATT_CCCD_UUID16) { c->h_fff4_cccd = dh; break; }
        }
        if (last >= svc_end) break;
        h = (uint16_t)(last + 1);
    }
    if (c->h_fff4_cccd) {
        uint8_t en[5] = { ATT_OP_WRITE_REQ, (uint8_t)c->h_fff4_cccd, (uint8_t)(c->h_fff4_cccd >> 8), 0x01, 0x00 };
        att_xfer(c, en, sizeof en, rsp, sizeof rsp, 2500);
    }
    return 0;
}

static int att_send_rsdk(att_ctx_t *c, const uint8_t *frame, uint16_t len)
{
    /* Always segment ATT Write Command (0x52) to <= 20-byte chunks:
     * Linux 5.4 raw BTPROTO_L2CAP ATT_CID=4 keeps default kernel OMTU=23 even after
     * manual ATT_OP_MTU_REQ, so writes > 23 bytes are silently dropped on Marlin3Lite,
     * while 20-byte chunks work reliably on every DJI Osmo Action 4 / 5 Pro / 6. */
    const uint16_t chunk_max = 20u;
    for (uint16_t off = 0; off < len; off = (uint16_t)(off + chunk_max)) {
        uint16_t n = (uint16_t)(len - off < chunk_max ? len - off : chunk_max);
        uint8_t pdu[32];
        pdu[0] = ATT_OP_WRITE_CMD;
        pdu[1] = (uint8_t)(c->h_fff5 & 0xFFu);
        pdu[2] = (uint8_t)(c->h_fff5 >> 8);
        memcpy(pdu + 3, frame + off, n);
        if (write(c->fd, pdu, (size_t)(3 + n)) != (ssize_t)(3 + n)) return -1;
        if (off + n < len) usleep(15000);
    }
    return 0;
}

static bool att_next_rsdk(att_ctx_t *c, osmo_frame_t *out, uint8_t snap[512], int timeout_ms)
{
    const int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end) {
        while (c->rx_len > 0) {
            /* Skip interleaved 0x55 DUML frames cleanly on 0xFFF4 (just like triklet RsdkTransport) */
            if (c->rx_buf[0] == OSMO_DUML_MAGIC && c->rx_len >= 3) {
                uint16_t dlen = (uint16_t)(osmo_rd16(c->rx_buf + 1) & 0x03FFu);
                if (dlen >= 3 && dlen <= c->rx_len) {
                    memmove(c->rx_buf, c->rx_buf + dlen, c->rx_len - dlen);
                    c->rx_len = (uint16_t)(c->rx_len - dlen);
                    continue;
                }
                if (dlen >= 3 && dlen < sizeof c->rx_buf) break; /* wait for rest of DUML frame */
            }
            if (c->rx_buf[0] != OSMO_RSDK_MAGIC) {
                memmove(c->rx_buf, c->rx_buf + 1, --c->rx_len);
                continue;
            }
            osmo_parse_res_t pr = osmo_parse_frame(c->rx_buf, c->rx_len, out);
            if (pr == OSMO_PARSE_OK) {
                memcpy(snap, c->rx_buf, out->frame_len);
                out->payload = snap + 14;
                memmove(c->rx_buf, c->rx_buf + out->frame_len, c->rx_len - out->frame_len);
                c->rx_len = (uint16_t)(c->rx_len - out->frame_len);
                return true;
            }
            if (pr == OSMO_PARSE_INVALID) {
                memmove(c->rx_buf, c->rx_buf + 1, --c->rx_len);
                continue;
            }
            break;
        }
        int rem = (int)(end - now_ms());
        if (rem <= 0) break;
        struct pollfd p = { .fd = c->fd, .events = POLLIN };
        if (poll(&p, 1, rem > 200 ? 200 : rem) <= 0) continue;
        uint8_t pdu[260];
        ssize_t n = read(c->fd, pdu, sizeof pdu);
        if (n <= 0) return false;
        if (pdu[0] == ATT_OP_HANDLE_VALUE_NTF && n > 3) {
            size_t dlen = (size_t)(n - 3);
            if (c->rx_len + dlen > sizeof c->rx_buf) c->rx_len = 0;
            if (dlen <= sizeof c->rx_buf) {
                memcpy(c->rx_buf + c->rx_len, pdu + 3, dlen);
                c->rx_len = (uint16_t)(c->rx_len + dlen);
            }
        }
    }
    return false;
}

static int rsdk_handshake(att_ctx_t *c, bool pair_mode)
{
    uint8_t frame[128], snap[512];
    uint16_t flen = 0;
    /* Always send verify_mode = 0 (OSMO_VERIFY_RECONNECT), matching DJI's
     * connect_cmd_frame.txt and YLabs-FPV/ShutterBridge:
     * - On Osmo Action 6, verify_mode=0 approves immediately (~200 ms) with NO
     *   touchscreen prompt required (whereas verify_mode=1 hangs indefinitely).
     * - On Action 4 / 5 Pro that require first-time PIN confirmation, verify_mode=0
     *   still triggers the on-screen prompt and sends verify_mode=2 once accepted. */
    osmo_build_connect_req(c->dev_id, c->local_mac_be,
                           OSMO_VERIFY_RECONNECT,
                           0x2198u, c->seq++, frame, sizeof frame, &flen);
    if (att_send_rsdk(c, frame, flen) < 0) return -1;

    int wait_ms = pair_mode ? 20000 : 3500;
    int64_t end = now_ms() + wait_ms;
    osmo_frame_t f;
    while (now_ms() < end) {
        if (!att_next_rsdk(c, &f, snap, (int)(end - now_ms()))) break;
        if ((f.type & OSMO_TYPE_ACK) && f.cmd_set == OSMO_SET_GENERAL &&
            f.cmd_id == OSMO_ID_CONNECT && f.payload_len >= 5 && f.payload[4] != 0) {
            return -2;
        }
        uint32_t cam_id = 0;
        bool allowed = false;
        if (osmo_parse_connect_verdict(&f, &cam_id, &allowed)) {
            if (!allowed) return -2;
            uint16_t alen = 0;
            osmo_build_connect_ack(c->dev_id, f.seq, frame, sizeof frame, &alen);
            att_send_rsdk(c, frame, alen);
            usleep(120000);
            return 0;
        }
    }
    return pair_mode ? -1 : 0; /* allow direct command on reconnect if camera omits verdict echo */
}

static bool rsdk_wait_status(att_ctx_t *c, osmo_status_t *st, int timeout_ms)
{
    uint8_t frame[64], snap[512];
    uint16_t flen = 0;
    osmo_build_subscribe(c->seq++, frame, sizeof frame, &flen);
    att_send_rsdk(c, frame, flen);

    int64_t end = now_ms() + timeout_ms;
    osmo_frame_t f;
    while (now_ms() < end) {
        if (!att_next_rsdk(c, &f, snap, (int)(end - now_ms()))) break;
        if (f.cmd_set == OSMO_SET_CAMERA && f.cmd_id == OSMO_ID_STATUS &&
            osmo_parse_status(f.payload, f.payload_len, st)) {
            return true;
        }
    }
    return false;
}

static bool rsdk_wait_rec_state(att_ctx_t *c, bool want_rec, osmo_status_t *st, int timeout_ms)
{
    uint8_t snap[512];
    int64_t end = now_ms() + timeout_ms;
    bool got_any = false;
    osmo_frame_t f;
    while (now_ms() < end) {
        if (!att_next_rsdk(c, &f, snap, (int)(end - now_ms()))) break;
        if (f.cmd_set == OSMO_SET_CAMERA && f.cmd_id == OSMO_ID_STATUS &&
            osmo_parse_status(f.payload, f.payload_len, st)) {
            got_any = true;
            bool is_rec = (st->status == OSMO_STATE_RECORDING || st->status == OSMO_STATE_PREREC);
            if (is_rec == want_rec) return true;
        }
    }
    return got_any;
}

int main(int argc, char **argv)
{
    init_paths();
    osmo_cfg_t cfg;
    osmo_cfg_load_file(g_cfg_path, &cfg);

    if (argc < 2) {
        printf("ERR usage Missing command (probe|scan|pair|start|stop|toggle|status|wake|sleep)\n");
        return 2;
    }

    /* Serialize concurrent CLI invocations cleanly on hci0 */
    int hlock = open(g_hci_lock, O_RDWR | O_CREAT | O_CLOEXEC, 0666);
    if (hlock >= 0) (void)flock(hlock, LOCK_EX);

    const char *cmd = argv[1];
    const int dev_id = 0;

    if (!strcmp(cmd, "probe")) return cmd_probe(dev_id, cfg.auto_hci_up);
    if (!strcmp(cmd, "scan")) {
        int sec = argc > 2 ? atoi(argv[2]) : 5;
        if (sec < 2) sec = 2;
        if (sec > 15) sec = 15;
        return cmd_scan(dev_id, cfg.auto_hci_up, sec);
    }

    const char *mac = (argc > 2 && argv[2][0]) ? argv[2] : cfg.camera_mac;
    if (!mac || !*mac) {
        printf("ERR not_paired No Osmo Action 6 MAC configured\n");
        return 1;
    }

    if (!strcmp(cmd, "wake")) {
        int wr = do_wake_adv(dev_id, cfg.auto_hci_up, mac, 1500);
        if (wr == -1) { printf("ERR no_hci0 Bluetooth adapter hci0 offline\n"); return 1; }
        if (wr < 0)   { printf("ERR bad_mac Invalid MAC address\n"); return 2; }
        printf("OK msg=Wake beacon sent\n");
        return 0;
    }

    bool pair_mode = !strcmp(cmd, "pair");
    bool is_start  = !strcmp(cmd, "start");
    bool is_stop   = !strcmp(cmd, "stop");
    bool is_toggle = !strcmp(cmd, "toggle");
    bool is_status = !strcmp(cmd, "status");
    bool is_sleep  = !strcmp(cmd, "sleep");

    if (!pair_mode && !is_start && !is_stop && !is_toggle && !is_status && !is_sleep) {
        printf("ERR usage Unknown command %s\n", cmd);
        return 2;
    }

    att_ctx_t ctx;
    int cr = att_connect(&ctx, dev_id, cfg.auto_hci_up, mac);
    if (cr == -1 && cfg.wake_on_trigger && (is_start || is_toggle)) {
        (void)do_wake_adv(dev_id, cfg.auto_hci_up, mac, 1200);
        cr = att_connect(&ctx, dev_id, cfg.auto_hci_up, mac);
    }
    if (cr == -3) { printf("ERR no_hci0 Bluetooth adapter hci0 offline\n"); return 1; }
    if (cr == -2) { printf("ERR bad_mac Invalid MAC address\n"); return 2; }
    if (cr < 0)   { printf("ERR connect_failed Could not connect to %s\n", mac); return 1; }

    if (att_discover_fff0(&ctx) < 0) {
        att_close(&ctx);
        printf("ERR gatt_failed Service 0xFFF0 not found\n");
        return 1;
    }

    int hr = rsdk_handshake(&ctx, pair_mode);
    if (hr < 0) {
        att_close(&ctx);
        printf("ERR %s %s\n", hr == -2 ? "rejected" : "pair_timeout",
               hr == -2 ? "Rejected on camera screen" : "Handshake timed out");
        return 1;
    }

    osmo_status_t st;
    memset(&st, 0, sizeof st);
    bool have_st = rsdk_wait_status(&ctx, &st, 1500);

    if (pair_mode) {
        uint8_t be[6];
        if (osmo_mac_parse(mac, be, NULL)) {
            osmo_mac_fmt_be(be, cfg.camera_mac);
            osmo_cfg_save_file(g_cfg_path, &cfg);
        }
        char det[64];
        if (have_st) {
            snprintf(det, sizeof det, "Bat %u%% · %.1f GB free",
                     (unsigned)st.battery_pct, (double)st.free_sd_mb / 1024.0);
        } else {
            snprintf(det, sizeof det, "Paired %s", cfg.camera_mac);
        }
        publish_home_status("green", "Ready", det, "Ready");
        att_close(&ctx);
        printf("OK rec=%d bat=%d sd=%u rec_s=%u msg=Paired %s\n",
               have_st ? (st.status == OSMO_STATE_RECORDING ? 1 : 0) : -1,
               have_st ? (int)st.battery_pct : -1,
               have_st ? (unsigned)st.free_sd_mb : 0u,
               have_st ? (unsigned)st.record_seconds : 0u,
               cfg.camera_mac);
        return 0;
    }

    if (is_status) {
        int rec = have_st ? (st.status == OSMO_STATE_RECORDING || st.status == OSMO_STATE_PREREC ? 1 : 0) : -1;
        if (have_st) {
            char det[64];
            snprintf(det, sizeof det, "Bat %u%% · %.1f GB free",
                     (unsigned)st.battery_pct, (double)st.free_sd_mb / 1024.0);
            publish_home_status(rec == 1 ? "red" : "green",
                                rec == 1 ? "Recording" : "Ready",
                                det, rec == 1 ? "REC" : "Ready");
        }
        att_close(&ctx);
        printf("OK rec=%d bat=%d sd=%u rec_s=%u\n",
               rec, have_st ? (int)st.battery_pct : -1,
               have_st ? (unsigned)st.free_sd_mb : 0u,
               have_st ? (unsigned)st.record_seconds : 0u);
        return 0;
    }

    uint8_t frame[64];
    uint16_t flen = 0;

    if (is_sleep) {
        osmo_build_sleep(ctx.seq++, frame, sizeof frame, &flen);
        att_send_rsdk(&ctx, frame, flen);
        usleep(250000);
        publish_home_status("grey", "Asleep", "Wake via WKP or Start REC", "Sleep");
        att_close(&ctx);
        printf("OK rec=0 bat=%d sd=%u msg=Camera sleeping\n",
               have_st ? (int)st.battery_pct : -1,
               have_st ? (unsigned)st.free_sd_mb : 0u);
        return 0;
    }

    bool target_start = is_start;
    if (is_toggle) {
        bool cur_rec = have_st && (st.status == OSMO_STATE_RECORDING || st.status == OSMO_STATE_PREREC);
        target_start = !cur_rec;
    }

    osmo_build_record(target_start, ctx.seq++, frame, sizeof frame, &flen);
    att_send_rsdk(&ctx, frame, flen);

    /* Wait for updated camera status reflecting the new recording state (skip stale in-flight push) */
    osmo_status_t st2;
    if (rsdk_wait_rec_state(&ctx, target_start, &st2, 2200)) {
        st = st2;
        have_st = true;
    }
    att_close(&ctx);

    int final_rec = have_st
        ? ((st.status == OSMO_STATE_RECORDING || st.status == OSMO_STATE_PREREC) ? 1 : 0)
        : (target_start ? 1 : 0);

    char det[64];
    if (have_st) {
        snprintf(det, sizeof det, "Bat %u%% · %.1f GB free",
                 (unsigned)st.battery_pct, (double)st.free_sd_mb / 1024.0);
    } else {
        snprintf(det, sizeof det, "%s", mac);
    }
    publish_home_status(final_rec ? "red" : "green",
                        final_rec ? "Recording" : "Ready",
                        det, final_rec ? "REC" : "Ready");

    printf("OK rec=%d bat=%d sd=%u rec_s=%u\n",
           final_rec,
           have_st ? (int)st.battery_pct : -1,
           have_st ? (unsigned)st.free_sd_mb : 0u,
           have_st ? (unsigned)st.record_seconds : 0u);
    return 0;
}
