// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * osmo_ble_cli.c — Zero-dependency DJI Goggles 3 native BLE CLI for DJI Osmo Action 6.
 *
 * Uses raw Linux AF_BLUETOOTH sockets (BTPROTO_HCI + BTPROTO_L2CAP ATT CID 4 +
 * HCI_CHANNEL_CONTROL kernel MGMT) over hci0. Zero BlueZ D-Bus, GLib, btmgmt, or
 * libbluetooth dependencies.
 *
 * Lifecycle & safety:
 *   - Strictly refuses to touch Bluetooth if DJI's bluetoothd is running.
 *   - `probe` is 100% read-only (never loads modules, starts hciattach, or powers hci0).
 *   - Any hciattach process or hci0 power/LE state started by this CLI is cleanly torn
 *     down (radio powered OFF via MGMT_POWERED=0 / HCIDEVDOWN, hciattach terminated)
 *     on every exit path and on SIGTERM/SIGINT/SIGHUP.
 *   - If hci0 is already powered on with LE active (e.g. kb_headphones A2DP), this CLI
 *     reuses it without disrupting the active connection and leaves it untouched on exit.
 *
 * Commands:
 *   osmo_action_cli probe
 *   osmo_action_cli scan   [seconds]
 *   osmo_action_cli pair   <AA:BB:CC:DD:EE:FF>
 *   osmo_action_cli start  [MAC]
 *   osmo_action_cli stop   [MAC]
 *   osmo_action_cli toggle [MAC]
 *   osmo_action_cli status [MAC]
 *   osmo_action_cli wake   [MAC]
 *   osmo_action_cli sleep  [MAC]
 *   osmo_action_cli clear-status
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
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
#include <sys/prctl.h>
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
#define HCIDEVDOWN    _IOW('H', 202, int)
#define HCIGETDEVINFO _IOR('H', 211, int)
#define HCI_FLAG_UP   (1u << 0)

/* Linux Kernel Bluetooth MGMT opcodes / events / settings */
#define MGMT_OP_READ_INFO    0x0004u
#define MGMT_OP_SET_POWERED  0x0005u
#define MGMT_OP_SET_LE       0x000Du
#define MGMT_EV_CMD_COMPLETE 0x0001u
#define MGMT_EV_CMD_STATUS   0x0002u
#define MGMT_SETTING_POWERED (1u << 0)
#define MGMT_SETTING_LE      (1u << 9)
#define MGMT_ST_BUSY         0x0Au
#define MGMT_ST_BAD_INDEX    0x11u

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
    uint8_t  pad[128]; /* Linux struct hci_dev_info is 92 bytes; keep generous headroom */
};
_Static_assert(sizeof(struct hci_dev_info_min) >= 128, "hci_dev_info_min must exceed Linux struct hci_dev_info (92 B)");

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

#define TG_BT_MOD_BT      "/system/lib/modules/bluetooth.ko"
#define TG_BT_MOD_UART    "/system/lib/modules/hci_uart.ko"
#define TG_BT_MOD_SPRD    "/system/lib/modules/sprdbt_tty.ko"
#define TG_BT_TTY         "/dev/ttyBT0"
#define TG_BT_TTY_BAUD    "3000000"
#define TG_BT_SYS_HCI0    "/sys/class/bluetooth/hci0"

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

static char g_cfg_path[256];
static char g_run_dir[256];
static char g_status_path[300];
static char g_hci_lock[300];

/* Ownership state: only tear down resources that THIS invocation started. */
static pid_t g_owned_hciattach = -1;
static int   g_owned_hci_up    = 0;
static int   g_owned_le_on     = 0;
static int   g_owned_dev_id    = 0;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms_abortable(int ms)
{
    const int64_t end = now_ms() + ms;
    while (!g_stop) {
        int64_t rem = end - now_ms();
        if (rem <= 0) break;
        usleep((useconds_t)((rem > 25 ? 25 : rem) * 1000));
    }
}

static void init_paths(void)
{
    const char *mod = getenv("TG_MOD_ID");
    const char *cfg = getenv("TG_CONFIG_FILE");
    const char *rroot = getenv("TG_RUN_ROOT");
    const char *rdir = getenv("TG_RUN_DIR");

    osmo_resolve_config_path(mod, cfg, TG_PATH_CONFIG, g_cfg_path, sizeof g_cfg_path);

    if (rdir && *rdir && (!mod || !*mod || !strcmp(mod, "osmo_action")))
        snprintf(g_run_dir, sizeof g_run_dir, "%s", rdir);
    else if (rroot && *rroot)
        snprintf(g_run_dir, sizeof g_run_dir, "%s/osmo_action", rroot);
    else
        snprintf(g_run_dir, sizeof g_run_dir, "%s/osmo_action", TG_PATH_RUN);

    mkdir(g_run_dir, 0771);
    snprintf(g_status_path, sizeof g_status_path, "%s/%s", g_run_dir, TG_HOME_STATUS);
    snprintf(g_hci_lock, sizeof g_hci_lock, "%s/hci.lock", g_run_dir);
}

/* ---- /proc inspection (PID-reuse safe; never relies on stale PID files) ---- */

static int read_proc_comm(pid_t pid, char *out, size_t cap)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/comm", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) return -1;
    out[n] = 0;
    out[strcspn(out, "\r\n")] = 0;
    return 0;
}

static unsigned long long read_proc_start_ticks(pid_t pid)
{
    char path[64], statbuf[512];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    if (tg_status_read(path, statbuf, sizeof statbuf) != 0) return 0;
    const char *p = strrchr(statbuf, ')');
    if (!p || p[1] != ' ') return 0;
    p += 2;
    for (int field = 3; field < 22 && p; field++)
        p = strchr(p, ' ') ? strchr(p, ' ') + 1 : NULL;
    return (p && *p >= '0' && *p <= '9') ? strtoull(p, NULL, 10) : 0;
}

/* Find first live process whose /proc/<pid>/comm starts with `prefix` (or exact match). */
static pid_t proc_find(const char *name, int exact, unsigned long long *out_start)
{
    DIR *d = opendir("/proc");
    if (!d) return -1;
    pid_t hit = -1;
    size_t nlen = strlen(name);
    for (struct dirent *e; (e = readdir(d)) != NULL; ) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        pid_t pid = (pid_t)atoi(e->d_name);
        if (pid <= 1) continue;
        char comm[48];
        if (read_proc_comm(pid, comm, sizeof comm) != 0) continue;
        int match = exact ? (strcmp(comm, name) == 0) : (strncmp(comm, name, nlen) == 0);
        if (match) {
            hit = pid;
            if (out_start) *out_start = read_proc_start_ticks(pid);
            break;
        }
    }
    closedir(d);
    return hit;
}

static int proc_running(const char *prefix)
{
    return proc_find(prefix, 0, NULL) > 1;
}

static void clear_home_status(void)
{
    unlink(g_status_path);
}

/* Pin Home status to the active tinkerglass session process (tgd or dji_glasses) so stale
 * "Recording" / battery cards automatically expire on reboot, session stop, or uninstall. */
static void publish_home_status(const char *tone, const char *val, const char *detail, const char *shortv)
{
    unsigned long long start = 0;
    pid_t owner = proc_find("tgd", 1, &start);
    if (owner <= 1) owner = proc_find("dji_glasses", 1, &start);
    if (owner <= 1 || start == 0) return;

    char buf[TG_HOME_STATUS_MAX];
    int n = snprintf(buf, sizeof buf,
                     "pid=%d\nstart=%llu\ntone=%s\nvalue=%s\ndetail=%s\nshort=%s\npill=devices %s -\n",
                     (int)owner, start, tone, val, detail, shortv, tone);
    if (n > 0 && (size_t)n < sizeof buf)
        tg_status_store(g_status_path, buf);
}

/* ---- Bounded child waiting & kernel Bluetooth MGMT helpers ---------------- */

static int wait_child_timeout(pid_t pid, int timeout_ms, int *out_status)
{
    int st = 0;
    const int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end && !g_stop) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            if (out_status) *out_status = st;
            return 0;
        }
        if (r < 0) return -1;
        usleep(25000);
    }
    kill(pid, SIGTERM);
    const int64_t kill_end = now_ms() + 500;
    while (now_ms() < kill_end) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            if (out_status) *out_status = st;
            return -2;
        }
        if (r < 0) return -1;
        usleep(25000);
    }
    kill(pid, SIGKILL);
    (void)waitpid(pid, &st, 0);
    if (out_status) *out_status = st;
    return -2;
}

static int mgmt_open(void)
{
    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) return -1;
    struct sockaddr_hci a;
    memset(&a, 0, sizeof a);
    a.hci_family = AF_BLUETOOTH;
    a.hci_dev = 0xFFFFu;        /* HCI_DEV_NONE */
    a.hci_channel = 3u;         /* HCI_CHANNEL_CONTROL */
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Read-only MGMT_OP_READ_INFO (0x0004): returns 0 on success, MGMT error (>0) on status error, -1 on I/O error. */
static int mgmt_read_info(int dev_id, uint32_t *out_settings, uint8_t local_mac_be[6], int timeout_ms)
{
    int fd = mgmt_open();
    if (fd < 0) return -1;

    uint8_t req[6] = {
        (uint8_t)(MGMT_OP_READ_INFO & 0xFFu), (uint8_t)(MGMT_OP_READ_INFO >> 8),
        (uint8_t)(dev_id & 0xFFu), (uint8_t)(dev_id >> 8),
        0x00, 0x00
    };
    if (write(fd, req, sizeof req) != (ssize_t)sizeof req) { close(fd); return -1; }

    int rc = -1;
    int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end && !g_stop) {
        int rem = (int)(end - now_ms());
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, rem > 150 ? 150 : (rem > 0 ? rem : 1)) <= 0) continue;
        uint8_t b[512];
        ssize_t n = read(fd, b, sizeof b);
        if (n < 9) continue;
        uint16_t ev = (uint16_t)(b[0] | ((uint16_t)b[1] << 8));
        uint16_t op = (uint16_t)(b[6] | ((uint16_t)b[7] << 8));
        if (ev == MGMT_EV_CMD_COMPLETE && op == MGMT_OP_READ_INFO && b[8] == 0 && n >= 26) {
            if (local_mac_be) {
                for (int i = 0; i < 6; i++) local_mac_be[i] = b[9 + (5 - i)];
            }
            if (out_settings) {
                *out_settings = (uint32_t)b[22] | ((uint32_t)b[23] << 8) |
                                ((uint32_t)b[24] << 16) | ((uint32_t)b[25] << 24);
            }
            rc = 0;
            break;
        }
        if ((ev == MGMT_EV_CMD_COMPLETE || ev == MGMT_EV_CMD_STATUS) && op == MGMT_OP_READ_INFO) {
            rc = b[8] ? (int)b[8] : -1;
            break;
        }
    }
    close(fd);
    return rc;
}

/* Send a 1-byte boolean MGMT command (MGMT_OP_SET_POWERED or MGMT_OP_SET_LE).
 * Returns MGMT status (0 = success), or -1 on transport/timeout error.
 * If allow_during_stop is non-zero, completes even while g_stop == 1 (for clean teardown). */
static int mgmt_set_bool(int dev_id, uint16_t opcode, uint8_t val, int timeout_ms, int allow_during_stop)
{
    int fd = mgmt_open();
    if (fd < 0) return -1;

    uint8_t req[7] = {
        (uint8_t)(opcode & 0xFFu), (uint8_t)(opcode >> 8),
        (uint8_t)(dev_id & 0xFFu), (uint8_t)(dev_id >> 8),
        0x01, 0x00, val ? 1u : 0u
    };
    if (write(fd, req, sizeof req) != (ssize_t)sizeof req) { close(fd); return -1; }

    int st = -1;
    int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end && (allow_during_stop || !g_stop)) {
        int rem = (int)(end - now_ms());
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, rem > 150 ? 150 : (rem > 0 ? rem : 1)) <= 0) continue;
        uint8_t b[256];
        ssize_t n = read(fd, b, sizeof b);
        if (n < 9) continue;
        uint16_t ev = (uint16_t)(b[0] | ((uint16_t)b[1] << 8));
        uint16_t op = (uint16_t)(b[6] | ((uint16_t)b[7] << 8));
        if ((ev == MGMT_EV_CMD_COMPLETE || ev == MGMT_EV_CMD_STATUS) && op == opcode) {
            st = (int)b[8];
            break;
        }
    }
    close(fd);
    return st;
}

static int wait_for_path(const char *path, int max_ms, pid_t watch_child)
{
    const int64_t end = now_ms() + max_ms;
    while (now_ms() < end && !g_stop) {
        if (access(path, F_OK) == 0) return 0;
        if (watch_child > 1) {
            int st = 0;
            if (waitpid(watch_child, &st, WNOHANG) == watch_child) return -2;
        }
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
    if (wait_child_timeout(pid, 5000, &st) != 0) return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

/* Start hciattach as a direct managed child (NOT a permanent detached daemon).
 * PR_SET_PDEATHSIG ensures even SIGKILL on this CLI cleans up hciattach automatically. */
static int start_managed_hciattach(void)
{
    if (proc_running("hciattach")) return 0;

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
        int nul = open("/dev/null", O_RDWR);
        if (nul >= 0) { dup2(nul, 0); dup2(nul, 1); dup2(nul, 2); }
        for (int fd = 3; fd < 1024; fd++) close(fd);
        sigset_t empty;
        sigemptyset(&empty);
        sigprocmask(SIG_SETMASK, &empty, NULL);
        execl("/system/bin/hciattach", "hciattach", "-n", TG_BT_TTY, "sprd", TG_BT_TTY_BAUD, (char *)NULL);
        execlp("hciattach", "hciattach", "-n", TG_BT_TTY, "sprd", TG_BT_TTY_BAUD, (char *)NULL);
        _exit(127);
    }

    g_owned_hciattach = pid;
    if (wait_for_path(TG_BT_SYS_HCI0, 10000, pid) != 0) {
        /* hci0 never came up: clean up child immediately */
        char comm[48];
        if (read_proc_comm(pid, comm, sizeof comm) == 0 && !strncmp(comm, "hciattach", 9))
            kill(pid, SIGTERM);
        (void)wait_child_timeout(pid, 1000, NULL);
        g_owned_hciattach = -1;
        return -1;
    }
    sleep_ms_abortable(250);
    return g_stop ? -1 : 0;
}

/* Tear down ONLY what this CLI invocation brought up (never disrupts an active kb_headphones link). */
static void teardown_hci(void)
{
    if (g_owned_hci_up) {
        const int64_t end = now_ms() + 2000;
        int st = -1;
        while (now_ms() < end) {
            st = mgmt_set_bool(g_owned_dev_id, MGMT_OP_SET_POWERED, 0, (int)(end - now_ms()), 1);
            if (st != MGMT_ST_BUSY) break;
            usleep(50000);
        }
        if (st != 0) {
            int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
            if (fd >= 0) {
                (void)ioctl(fd, HCIDEVDOWN, g_owned_dev_id);
                close(fd);
            }
        }
        if (g_owned_le_on)
            (void)mgmt_set_bool(g_owned_dev_id, MGMT_OP_SET_LE, 0, 800, 1);
        g_owned_hci_up = 0;
        g_owned_le_on = 0;
    } else if (g_owned_le_on) {
        (void)mgmt_set_bool(g_owned_dev_id, MGMT_OP_SET_LE, 0, 800, 1);
        g_owned_le_on = 0;
    }

    if (g_owned_hciattach > 1) {
        pid_t pid = g_owned_hciattach;
        g_owned_hciattach = -1;
        char comm[48];
        if (read_proc_comm(pid, comm, sizeof comm) == 0 && !strncmp(comm, "hciattach", 9))
            kill(pid, SIGTERM);
        int st = 0;
        const int64_t end = now_ms() + 1500;
        while (now_ms() < end) {
            pid_t r = waitpid(pid, &st, WNOHANG);
            if (r == pid || r < 0) return;
            usleep(25000);
        }
        kill(pid, SIGKILL);
        (void)waitpid(pid, &st, 0);
    }
}

/* Bring up DJI Goggles 3 Unisoc Bluetooth chip when hci0 is absent. */
static int ensure_g3_bt_hardware(void)
{
    if (access(TG_BT_SYS_HCI0, F_OK) == 0) return 0;
    if (proc_running("bluetoothd")) return -4; /* DJI phone link active */

    if (access("/sys/module/bluetooth", F_OK) != 0 && access(TG_BT_MOD_BT, F_OK) == 0)
        (void)run_insmod(TG_BT_MOD_BT);
    if (access("/sys/module/hci_uart", F_OK) != 0 && access(TG_BT_MOD_UART, F_OK) == 0)
        (void)run_insmod(TG_BT_MOD_UART);
    if (access(TG_BT_TTY, F_OK) != 0 && access(TG_BT_MOD_SPRD, F_OK) == 0) {
        (void)run_insmod(TG_BT_MOD_SPRD);
        (void)wait_for_path(TG_BT_TTY, 2500, -1);
    }
    if (g_stop) return -1;
    if (access(TG_BT_TTY, F_OK) == 0 && access(TG_BT_SYS_HCI0, F_OK) != 0) {
        if (start_managed_hciattach() != 0) return -2;
    }
    return access(TG_BT_SYS_HCI0, F_OK) == 0 ? 0 : -2;
}

/* Return values: 0 = ok, -1 = socket err, -2 = no hci0, -4 = bluetoothd busy. */
static int hci_check_and_up(int dev_id, int auto_up, uint8_t local_mac_be[6], int *out_up)
{
    if (out_up) *out_up = 0;
    if (auto_up && proc_running("bluetoothd")) return -4;
    if (auto_up && dev_id == 0) {
        int hr = ensure_g3_bt_hardware();
        if (hr == -4) return -4;
    }
    if (g_stop) return -1;

    int fd = socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) return -1;

    struct hci_dev_info_min di;
    memset(&di, 0, sizeof di);
    di.dev_id = (uint16_t)dev_id;
    if (ioctl(fd, HCIGETDEVINFO, &di) < 0) {
        close(fd);
        return -2;
    }

    int is_up = (di.flags & HCI_FLAG_UP) ? 1 : 0;
    if (auto_up) {
        g_owned_dev_id = dev_id;
        uint32_t settings = 0;
        /* Right after hciattach creates hci0, MGMT may return ST_BAD_INDEX until kernel HCI init finishes. */
        int mr = -1;
        for (int tries = 0; tries < 25 && !g_stop; tries++) {
            mr = mgmt_read_info(dev_id, &settings, NULL, 1200);
            if (mr == 0 || (mr != (int)MGMT_ST_BAD_INDEX && mr != (int)MGMT_ST_BUSY)) break;
            sleep_ms_abortable(150);
        }
        int have_mgmt = (mr == 0);
        int was_le = have_mgmt ? ((settings & MGMT_SETTING_LE) != 0) : 0;
        int was_powered = have_mgmt ? ((settings & MGMT_SETTING_POWERED) != 0) : is_up;

        /* Enable LE before powering on (matches kernel MGMT order and preserves active A2DP). */
        if (!was_le && have_mgmt) {
            if (mgmt_set_bool(dev_id, MGMT_OP_SET_LE, 1, 1500, 0) == 0)
                g_owned_le_on = 1;
        }
        if (!was_powered && !g_stop) {
            int p_ok = 0;
            if (have_mgmt && mgmt_set_bool(dev_id, MGMT_OP_SET_POWERED, 1, 4000, 0) == 0) {
                p_ok = 1;
            } else {
                for (int tries = 0; tries < 6 && !g_stop; tries++) {
                    if (ioctl(fd, HCIDEVUP, dev_id) == 0 || errno == EALREADY) {
                        p_ok = 1;
                        break;
                    }
                    sleep_ms_abortable(250);
                }
            }
            if (p_ok) {
                g_owned_hci_up = 1;
                sleep_ms_abortable(200);
                if (!was_le && !g_owned_le_on) {
                    if (mgmt_set_bool(dev_id, MGMT_OP_SET_LE, 1, 1500, 0) == 0)
                        g_owned_le_on = 1;
                }
            }
        }
        memset(&di, 0, sizeof di);
        di.dev_id = (uint16_t)dev_id;
        if (ioctl(fd, HCIGETDEVINFO, &di) == 0)
            is_up = (di.flags & HCI_FLAG_UP) ? 1 : 0;
    }

    if (out_up) *out_up = is_up;
    if (local_mac_be) {
        for (int i = 0; i < 6; i++) local_mac_be[i] = di.bdaddr.b[5 - i];
    }
    close(fd);
    return 0;
}

static int hci_open(int dev_id, int auto_up, uint8_t local_mac_be[6], int *out_err)
{
    int is_up = 0;
    int st = hci_check_and_up(dev_id, auto_up, local_mac_be, &is_up);
    if (out_err) *out_err = st;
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

/* Strictly READ-ONLY probe: NEVER loads modules, starts hciattach, or changes radio state. */
static int cmd_probe(int dev_id)
{
    uint8_t mac_be[6] = {0};
    int is_up = 0;
    int st = hci_check_and_up(dev_id, 0 /* strictly read-only */, mac_be, &is_up);
    int has_sysfs  = access(TG_BT_SYS_HCI0, F_OK) == 0 ? 1 : 0;
    int has_bt_mod = access("/sys/module/bluetooth", F_OK) == 0 ? 1 : 0;
    int has_sprd_ko = access(TG_BT_MOD_SPRD, F_OK) == 0 ? 1 : 0;
    int has_tty    = access(TG_BT_TTY, F_OK) == 0 ? 1 : 0;
    int has_attach = proc_running("hciattach");
    int has_btd    = proc_running("bluetoothd");
    uint32_t mset  = 0;
    int le_on      = (st == 0 && mgmt_read_info(dev_id, &mset, NULL, 500) == 0)
                   ? ((mset & MGMT_SETTING_LE) ? 1 : 0) : 0;

    char mac_s[18];
    osmo_mac_fmt_be(mac_be, mac_s);

    const char *state = st == 0 ? (is_up ? "up" : "down") : "idle";
    printf("PROBE hci0=%s le=%d mac=%s sysfs=%d ttyBT0=%d sprd_ko=%d attach=%d bt_mod=%d bluetoothd=%d\n",
           state, le_on, mac_s, has_sysfs, has_tty, has_sprd_ko, has_attach, has_bt_mod, has_btd);
    if (has_btd) {
        printf("ERR bt_busy DJI bluetoothd is active (restart goggles to use BLE)\n");
        return 1;
    }
    if (st == 0 && is_up) {
        printf("OK msg=hci0 UP (%s) LE=%d (read-only)\n", mac_s, le_on);
        return 0;
    }
    if (has_tty || has_sprd_ko || st == 0) {
        printf("OK msg=BT radio idle & ready on demand (read-only)\n");
        return 0;
    }
    printf("ERR no_hci0 hci0=%s ttyBT0=%d sprd_ko=%d attach=%d\n",
           state, has_tty, has_sprd_ko, has_attach);
    return 1;
}

static int cmd_scan(int dev_id, int auto_up, int seconds)
{
    uint8_t local_mac[6];
    int herr = 0;
    int fd = hci_open(dev_id, auto_up, local_mac, &herr);
    if (fd < 0) {
        if (herr == -4) printf("ERR bt_busy DJI bluetoothd is using Bluetooth; restart goggles\n");
        else            printf("ERR no_hci0 Bluetooth adapter hci0 offline\n");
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
    sleep_ms_abortable(50);
    hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_SCAN_PARAM, scan_param, sizeof scan_param);
    sleep_ms_abortable(50);
    if (!g_stop)
        hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_SCAN_EN, scan_on, sizeof scan_on);

    const int64_t end = now_ms() + (int64_t)seconds * 1000;
    struct { uint8_t mac_le[6]; int rssi; uint8_t model; char name[48]; bool is_dji; } found[24];
    int nfound = 0;

    while (now_ms() < end && !g_stop) {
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

    /* Always disable LE scan on exit (including SIGTERM/SIGINT). */
    (void)hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_SCAN_EN, scan_off, sizeof scan_off);
    usleep(40000);
    close(fd);

    if (g_stop) {
        printf("ERR cancelled Scan interrupted\n");
        return 1;
    }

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
    int herr = 0;
    int fd = hci_open(dev_id, auto_up, NULL, &herr);
    if (fd < 0) return herr == -4 ? -4 : -1;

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
    if (!g_stop) {
        hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_ADV_ENABLE, on, 1);
        sleep_ms_abortable(dur_ms);
    }
    /* Always stop advertising on exit (including signal interruption). */
    (void)hci_send_cmd(fd, OGF_LE_CTL, OCF_LE_SET_ADV_ENABLE, off, 1);
    usleep(40000);
    close(fd);
    if (!g_stop) sleep_ms_abortable(350);
    return g_stop ? -5 : 0;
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
    int herr = 0;
    int hfd = hci_open(dev_id, auto_up, NULL, &herr);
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
    sleep_ms_abortable(40);
    if (g_stop) { close(hfd); return -1; }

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
    while (now_ms() < end && !g_stop) {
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
                sleep_ms_abortable(120);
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
    int fd = socket(AF_BLUETOOTH, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, BTPROTO_L2CAP);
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
    int r = connect(fd, (struct sockaddr *)&rem, sizeof rem);
    if (r < 0 && errno == EINPROGRESS) {
        int64_t end = now_ms() + 3500;
        while (now_ms() < end && !g_stop) {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            int pr = poll(&p, 1, 150);
            if (pr > 0) {
                int soerr = 0;
                socklen_t sl = sizeof soerr;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) {
                    r = 0;
                    break;
                }
                r = -1;
                break;
            }
            if (pr < 0 && errno != EINTR) { r = -1; break; }
        }
    }
    if (r < 0 || g_stop) {
        close(fd);
        return -1;
    }
    /* Restore blocking mode for subsequent ATT write/read operations */
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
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
    int hst = hci_check_and_up(dev_id, auto_up, c->local_mac_be, &is_up);
    if (hst == -4) return -4; /* bt_busy */
    if (hst < 0 || !is_up) return -3; /* no_hci0 */
    c->dev_id = osmo_device_id_from_mac(c->local_mac_be);

    const uint8_t types[2][2] = {
        { 0x00u, BDADDR_LE_PUBLIC },
        { 0x01u, BDADDR_LE_RANDOM },
    };
    for (int t = 0; t < 2 && !g_stop; t++) {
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
            c->hci_fd = hfd;
            c->hci_handle = handle;
            att_close(c);
        } else if (!g_stop) {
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
    if (g_stop) return -1;
    if (write(c->fd, req, rlen) != (ssize_t)rlen) return -1;
    const int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end && !g_stop) {
        int rem = (int)(end - now_ms());
        struct pollfd p = { .fd = c->fd, .events = POLLIN };
        if (poll(&p, 1, rem > 200 ? 200 : (rem > 0 ? rem : 1)) <= 0) continue;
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
    const int64_t deadline = now_ms() + 8000;
    const uint8_t mtu_req[3] = { ATT_OP_MTU_REQ, 247, 0 };
    int n = att_xfer(c, mtu_req, sizeof mtu_req, rsp, sizeof rsp, 2500);
    if (n >= 3 && rsp[0] == ATT_OP_MTU_RSP) {
        uint16_t m = osmo_rd16(rsp + 1);
        if (m >= 23 && m <= 247) c->mtu = m;
    }

    uint16_t svc_start = 0, svc_end = 0;
    uint32_t h = 0x0001u;
    for (int rounds = 0; rounds < 64 && h <= 0xFFFFu && !svc_start && now_ms() < deadline && !g_stop; rounds++) {
        uint8_t req[7] = { ATT_OP_READ_BY_GRP_REQ, (uint8_t)h, (uint8_t)(h >> 8), 0xFF, 0xFF, 0x00, 0x28 };
        n = att_xfer(c, req, sizeof req, rsp, sizeof rsp, 2000);
        uint32_t next_h = 0;
        int pr = osmo_att_parse_read_by_grp(rsp, n, h, &svc_start, &svc_end, &next_h);
        if (pr == 1) break;
        if (pr < 0 || next_h <= h) break;
        h = next_h;
    }
    if (!svc_start) return -1;

    h = svc_start;
    for (int rounds = 0; rounds < 64 && h <= (uint32_t)svc_end && now_ms() < deadline && !g_stop; rounds++) {
        uint8_t req[7] = { ATT_OP_READ_BY_TYPE_REQ, (uint8_t)h, (uint8_t)(h >> 8),
                           (uint8_t)svc_end, (uint8_t)(svc_end >> 8), 0x03, 0x28 };
        n = att_xfer(c, req, sizeof req, rsp, sizeof rsp, 2000);
        uint32_t next_h = 0;
        if (osmo_att_parse_read_by_type(rsp, n, h, svc_end, &c->h_fff4, &c->h_fff5, &next_h) < 0)
            break;
        if (next_h <= h) break;
        h = next_h;
    }
    if (!c->h_fff4 || !c->h_fff5) return -1;

    h = (uint32_t)c->h_fff4 + 1u;
    for (int rounds = 0; rounds < 64 && h <= (uint32_t)svc_end && !c->h_fff4_cccd && now_ms() < deadline && !g_stop; rounds++) {
        uint8_t req[5] = { ATT_OP_FIND_INFO_REQ, (uint8_t)h, (uint8_t)(h >> 8),
                           (uint8_t)svc_end, (uint8_t)(svc_end >> 8) };
        n = att_xfer(c, req, sizeof req, rsp, sizeof rsp, 2000);
        uint32_t next_h = 0;
        int pr = osmo_att_parse_find_info(rsp, n, h, svc_end, &c->h_fff4_cccd, &next_h);
        if (pr == 1) break;
        if (pr < 0 || next_h <= h) break;
        h = next_h;
    }
    if (c->h_fff4_cccd && !g_stop) {
        uint8_t en[5] = { ATT_OP_WRITE_REQ, (uint8_t)c->h_fff4_cccd, (uint8_t)(c->h_fff4_cccd >> 8), 0x01, 0x00 };
        att_xfer(c, en, sizeof en, rsp, sizeof rsp, 2500);
    }
    return g_stop ? -1 : 0;
}

static int att_send_rsdk(att_ctx_t *c, const uint8_t *frame, uint16_t len)
{
    /* Segment ATT Write Command (0x52) to <= 20-byte chunks: Linux 5.4 raw ATT_CID=4
     * keeps kernel OMTU=23 even after ATT_OP_MTU_REQ, silently dropping > 23 B writes. */
    const uint16_t chunk_max = 20u;
    for (uint16_t off = 0; off < len && !g_stop; off = (uint16_t)(off + chunk_max)) {
        uint16_t n = (uint16_t)(len - off < chunk_max ? len - off : chunk_max);
        uint8_t pdu[32];
        pdu[0] = ATT_OP_WRITE_CMD;
        pdu[1] = (uint8_t)(c->h_fff5 & 0xFFu);
        pdu[2] = (uint8_t)(c->h_fff5 >> 8);
        memcpy(pdu + 3, frame + off, n);
        if (write(c->fd, pdu, (size_t)(3 + n)) != (ssize_t)(3 + n)) return -1;
        if (off + n < len) sleep_ms_abortable(15);
    }
    return g_stop ? -1 : 0;
}

static bool att_next_rsdk(att_ctx_t *c, osmo_frame_t *out, uint8_t snap[512], int timeout_ms)
{
    const int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end && !g_stop) {
        while (c->rx_len > 0) {
            if (c->rx_buf[0] == OSMO_DUML_MAGIC && c->rx_len >= 3) {
                uint16_t dlen = (uint16_t)(osmo_rd16(c->rx_buf + 1) & 0x03FFu);
                if (dlen >= 3 && dlen <= c->rx_len) {
                    memmove(c->rx_buf, c->rx_buf + dlen, c->rx_len - dlen);
                    c->rx_len = (uint16_t)(c->rx_len - dlen);
                    continue;
                }
                if (dlen >= 3 && dlen < sizeof c->rx_buf) break;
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
    osmo_build_connect_req(c->dev_id, c->local_mac_be,
                           OSMO_VERIFY_RECONNECT,
                           0x2198u, c->seq++, frame, sizeof frame, &flen);
    if (att_send_rsdk(c, frame, flen) < 0) return -1;

    int wait_ms = pair_mode ? 20000 : 3500;
    int64_t end = now_ms() + wait_ms;
    osmo_frame_t f;
    while (now_ms() < end && !g_stop) {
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
            sleep_ms_abortable(120);
            return 0;
        }
    }
    if (g_stop) return -1;
    return pair_mode ? -1 : 0;
}

static bool rsdk_wait_status(att_ctx_t *c, osmo_status_t *st, int timeout_ms)
{
    uint8_t frame[64], snap[512];
    uint16_t flen = 0;
    osmo_build_subscribe(c->seq++, frame, sizeof frame, &flen);
    att_send_rsdk(c, frame, flen);

    int64_t end = now_ms() + timeout_ms;
    osmo_frame_t f;
    while (now_ms() < end && !g_stop) {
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
    while (now_ms() < end && !g_stop) {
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

/* Timed non-blocking flock acquisition so a stuck peer can never wedge callers forever. */
static int acquire_hci_lock(int timeout_ms)
{
    int fd = open(g_hci_lock, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    const int64_t end = now_ms() + timeout_ms;
    while (now_ms() < end && !g_stop) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
        if (errno != EWOULDBLOCK && errno != EINTR) break;
        usleep(50000);
    }
    close(fd);
    return -1;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    init_paths();
    osmo_cfg_t cfg;
    osmo_cfg_load_file(g_cfg_path, &cfg);

    if (argc < 2) {
        printf("ERR usage Missing command (probe|scan|pair|start|stop|toggle|status|wake|sleep|clear-status)\n");
        return 2;
    }

    const char *cmd = argv[1];
    if (!strcmp(cmd, "clear-status")) {
        clear_home_status();
        printf("OK msg=Home status cleared\n");
        return 0;
    }

    /* Probe is strictly read-only and does not need to hold the exclusive radio lock. */
    const int dev_id = 0;
    if (!strcmp(cmd, "probe")) return cmd_probe(dev_id);

    int hlock = acquire_hci_lock(15000);
    if (hlock < 0) {
        printf("ERR busy Another Bluetooth operation is in progress\n");
        return 1;
    }

    int rc = 1;
    if (!strcmp(cmd, "scan")) {
        int sec = argc > 2 ? atoi(argv[2]) : 5;
        if (sec < 2) sec = 2;
        if (sec > 15) sec = 15;
        rc = cmd_scan(dev_id, cfg.auto_hci_up, sec);
        goto out;
    }

    const char *mac = (argc > 2 && argv[2][0]) ? argv[2] : cfg.camera_mac;
    if (!mac || !*mac) {
        printf("ERR not_paired No Osmo Action 6 MAC configured\n");
        rc = 1;
        goto out;
    }

    if (!strcmp(cmd, "wake")) {
        int wr = do_wake_adv(dev_id, cfg.auto_hci_up, mac, 1500);
        if (wr == -4)      { printf("ERR bt_busy DJI bluetoothd is using Bluetooth; restart goggles\n"); rc = 1; }
        else if (wr == -1) { printf("ERR no_hci0 Bluetooth adapter hci0 offline\n"); rc = 1; }
        else if (wr == -2) { printf("ERR bad_mac Invalid MAC address\n"); rc = 2; }
        else if (wr == -5) { printf("ERR cancelled Wake interrupted\n"); rc = 1; }
        else               { printf("OK msg=Wake beacon sent\n"); rc = 0; }
        goto out;
    }

    bool pair_mode = !strcmp(cmd, "pair");
    bool is_start  = !strcmp(cmd, "start");
    bool is_stop   = !strcmp(cmd, "stop");
    bool is_toggle = !strcmp(cmd, "toggle");
    bool is_status = !strcmp(cmd, "status");
    bool is_sleep  = !strcmp(cmd, "sleep");

    if (!pair_mode && !is_start && !is_stop && !is_toggle && !is_status && !is_sleep) {
        printf("ERR usage Unknown command %s\n", cmd);
        rc = 2;
        goto out;
    }

    att_ctx_t ctx;
    int cr = att_connect(&ctx, dev_id, cfg.auto_hci_up, mac);
    if (cr == -1 && !g_stop && cfg.wake_on_trigger && (is_start || is_toggle)) {
        (void)do_wake_adv(dev_id, cfg.auto_hci_up, mac, 1200);
        if (!g_stop) cr = att_connect(&ctx, dev_id, cfg.auto_hci_up, mac);
    }
    if (cr == -4) { printf("ERR bt_busy DJI bluetoothd is using Bluetooth; restart goggles\n"); rc = 1; goto out; }
    if (cr == -3) { printf("ERR no_hci0 Bluetooth adapter hci0 offline\n"); rc = 1; goto out; }
    if (cr == -2) { printf("ERR bad_mac Invalid MAC address\n"); rc = 2; goto out; }
    if (cr < 0) {
        clear_home_status();
        printf("ERR connect_failed Could not connect to %s\n", mac);
        rc = 1;
        goto out;
    }

    if (att_discover_fff0(&ctx) < 0) {
        att_close(&ctx);
        printf("ERR gatt_failed Service 0xFFF0 not found\n");
        rc = 1;
        goto out;
    }

    int hr = rsdk_handshake(&ctx, pair_mode);
    if (hr < 0) {
        att_close(&ctx);
        printf("ERR %s %s\n", hr == -2 ? "rejected" : "pair_timeout",
               hr == -2 ? "Rejected on camera screen" : "Handshake timed out");
        rc = 1;
        goto out;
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
            snprintf(det, sizeof det, "Last: Bat %u%% · %.1f GB free",
                     (unsigned)st.battery_pct, (double)st.free_sd_mb / 1024.0);
        } else {
            snprintf(det, sizeof det, "Linked %s", cfg.camera_mac);
        }
        publish_home_status("green", "Ready", det, "Ready");
        att_close(&ctx);
        printf("OK rec=%d bat=%d sd=%u rec_s=%u msg=Paired %s\n",
               have_st ? (st.status == OSMO_STATE_RECORDING ? 1 : 0) : -1,
               have_st ? (int)st.battery_pct : -1,
               have_st ? (unsigned)st.free_sd_mb : 0u,
               have_st ? (unsigned)st.record_seconds : 0u,
               cfg.camera_mac);
        rc = 0;
        goto out;
    }

    if (is_status) {
        int rec = have_st ? (st.status == OSMO_STATE_RECORDING || st.status == OSMO_STATE_PREREC ? 1 : 0) : -1;
        if (have_st) {
            char det[64];
            snprintf(det, sizeof det, "Last: Bat %u%% · %.1f GB free",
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
        rc = 0;
        goto out;
    }

    uint8_t frame[64];
    uint16_t flen = 0;

    if (is_sleep) {
        osmo_build_sleep(ctx.seq++, frame, sizeof frame, &flen);
        att_send_rsdk(&ctx, frame, flen);
        sleep_ms_abortable(250);
        clear_home_status();
        att_close(&ctx);
        printf("OK rec=0 bat=%d sd=%u msg=Camera sleeping\n",
               have_st ? (int)st.battery_pct : -1,
               have_st ? (unsigned)st.free_sd_mb : 0u);
        rc = 0;
        goto out;
    }

    bool target_start = is_start;
    if (is_toggle) {
        bool cur_rec = have_st && (st.status == OSMO_STATE_RECORDING || st.status == OSMO_STATE_PREREC);
        target_start = !cur_rec;
    }

    osmo_build_record(target_start, ctx.seq++, frame, sizeof frame, &flen);
    att_send_rsdk(&ctx, frame, flen);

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
        snprintf(det, sizeof det, "Last: Bat %u%% · %.1f GB free",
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
    rc = 0;

out:
    teardown_hci();
    close(hlock);
    return rc;
}
