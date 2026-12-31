// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * osmo_logic.h — Pure C11 config, MAC, scan-line, CLI-result, and toast formatting
 *                shared by osmo_ble_cli.c, osmo_app.c, head_gestures_daemon.c,
 *                and host unit tests.
 */
#ifndef OSMO_LOGIC_H
#define OSMO_LOGIC_H

#include <ctype.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "osmo_rsdk.h"

typedef struct {
    char camera_mac[18];
    char camera_model[32];
    int  wake_on_trigger;
    int  auto_hci_up;
    int  hud_toast;
} osmo_cfg_t;

typedef struct {
    char    mac[18];
    int     rssi;
    uint8_t model_id;
    char    model_name[32];
    char    adv_name[48];
} osmo_scan_item_t;

typedef struct {
    int  ok;
    int  recording;    /* -1 unknown, 0 stopped, 1 recording */
    int  battery_pct;  /* -1 unknown, 0..100 */
    int  sd_mb;        /* -1 unknown, >=0 */
    int  rec_s;        /* >=0 */
    char err_code[32];
    char detail[80];
} osmo_cli_res_t;

typedef struct {
    char title[48];
    char sub[80];
    int  tone; /* 0 = grey/stopped, 1 = red/rec, 2 = amber/warn, 3 = green/ok */
} osmo_toast_t;

static inline bool osmo_mac_parse(const char *str, uint8_t be_out[6], uint8_t le_out[6])
{
    if (!str || strlen(str) < 17) return false;
    unsigned v[6];
    if (sscanf(str, "%2x:%2x:%2x:%2x:%2x:%2x",
               &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
        return false;
    for (int i = 0; i < 6; i++) {
        if (v[i] > 0xFFu) return false;
        if (be_out) be_out[i] = (uint8_t)v[i];
        if (le_out) le_out[5 - i] = (uint8_t)v[i];
    }
    return true;
}

static inline void osmo_mac_fmt_be(const uint8_t be[6], char out[18])
{
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             be[0], be[1], be[2], be[3], be[4], be[5]);
}

static inline void osmo_mac_fmt_le(const uint8_t le[6], char out[18])
{
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             le[5], le[4], le[3], le[2], le[1], le[0]);
}

static inline void osmo_cfg_defaults(osmo_cfg_t *c)
{
    memset(c, 0, sizeof *c);
    snprintf(c->camera_model, sizeof c->camera_model, "Osmo Action 6");
    c->wake_on_trigger = 1;
    c->auto_hci_up = 1;
    c->hud_toast = 1;
}

static inline int osmo_parse_bool_val(const char *v, int dflt)
{
    if (!v || !*v) return dflt;
    if (!strcmp(v, "1") || !strcmp(v, "true") || !strcmp(v, "yes") || !strcmp(v, "on")) return 1;
    if (!strcmp(v, "0") || !strcmp(v, "false") || !strcmp(v, "no") || !strcmp(v, "off")) return 0;
    return dflt;
}

static inline void osmo_cfg_parse(const char *text, osmo_cfg_t *c)
{
    osmo_cfg_defaults(c);
    if (!text) return;
    for (const char *l = text; l && *l; ) {
        const char *nl = strchr(l, '\n');
        size_t len = nl ? (size_t)(nl - l) : strlen(l);
        if (len && l[len - 1] == '\r') len--;
        if (len > 0 && len < 160) {
            char line[160];
            memcpy(line, l, len);
            line[len] = 0;
            char *eq = strchr(line, '=');
            if (eq) {
                *eq++ = 0;
                if (!strcmp(line, "camera_mac")) {
                    uint8_t be[6];
                    if (osmo_mac_parse(eq, be, NULL)) osmo_mac_fmt_be(be, c->camera_mac);
                    else c->camera_mac[0] = 0;
                } else if (!strcmp(line, "camera_model") && *eq) {
                    snprintf(c->camera_model, sizeof c->camera_model, "%.*s", (int)(sizeof c->camera_model - 1), eq);
                } else if (!strcmp(line, "wake_on_trigger")) {
                    c->wake_on_trigger = osmo_parse_bool_val(eq, 1);
                } else if (!strcmp(line, "auto_hci_up")) {
                    c->auto_hci_up = osmo_parse_bool_val(eq, 1);
                } else if (!strcmp(line, "hud_toast")) {
                    c->hud_toast = osmo_parse_bool_val(eq, 1);
                }
            }
        }
        l = nl ? nl + 1 : NULL;
    }
}

static inline int osmo_cfg_load_file(const char *path, osmo_cfg_t *c)
{
    osmo_cfg_defaults(c);
    if (!path) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    osmo_cfg_parse(buf, c);
    return 0;
}

static inline int osmo_cfg_save_file(const char *path, const osmo_cfg_t *c)
{
    if (!path || !c) return -1;
    char tmp[320];
    if (snprintf(tmp, sizeof tmp, "%s.%d.tmp", path, (int)getpid()) >= (int)sizeof tmp) return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    char out[512];
    int n = snprintf(out, sizeof out,
                     "camera_mac=%s\ncamera_model=%s\nwake_on_trigger=%d\nauto_hci_up=%d\nhud_toast=%d\n",
                     c->camera_mac,
                     c->camera_model[0] ? c->camera_model : "Osmo Action 6",
                     c->wake_on_trigger ? 1 : 0,
                     c->auto_hci_up ? 1 : 0,
                     c->hud_toast ? 1 : 0);
    ssize_t wr = (n > 0 && (size_t)n < sizeof out) ? write(fd, out, (size_t)n) : -1;
    int cr = close(fd);
    if (wr != n || cr < 0 || rename(tmp, path) < 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* Resolve osmo_action.conf safely even when osmo_action_cli is invoked by ANOTHER mod
 * (such as head_gestures_daemon) whose inherited environment sets TG_MOD_ID=head_gestures
 * and TG_CONFIG_FILE=.../head_gestures.conf. */
static inline void osmo_resolve_config_path(const char *env_mod_id, const char *env_cfg_file,
                                            const char *default_cfg_dir, char *out, size_t cap)
{
    if (!out || cap == 0) return;
    if (env_cfg_file && *env_cfg_file) {
        if (!env_mod_id || !*env_mod_id || !strcmp(env_mod_id, "osmo_action")) {
            snprintf(out, cap, "%s", env_cfg_file);
            return;
        }
        const char *slash = strrchr(env_cfg_file, '/');
        if (slash && slash > env_cfg_file) {
            snprintf(out, cap, "%.*s/osmo_action.conf", (int)(slash - env_cfg_file), env_cfg_file);
            return;
        }
    }
    if (default_cfg_dir && *default_cfg_dir)
        snprintf(out, cap, "%s/osmo_action.conf", default_cfg_dir);
    else
        snprintf(out, cap, "osmo_action.conf");
}

/* Parse "CAM AA:BB:CC:DD:EE:FF|-48|0x18|Osmo Action 6|DJI Action 6" */
static inline bool osmo_parse_scan_line(const char *line, osmo_scan_item_t *out)
{
    if (!line || !out || strncmp(line, "CAM ", 4) != 0) return false;
    memset(out, 0, sizeof *out);
    char copy[192];
    snprintf(copy, sizeof copy, "%s", line + 4);
    copy[strcspn(copy, "\r\n")] = 0;

    char *p1 = strchr(copy, '|'); if (!p1) return false; *p1++ = 0;
    char *p2 = strchr(p1, '|');   if (!p2) return false; *p2++ = 0;
    char *p3 = strchr(p2, '|');   if (!p3) return false; *p3++ = 0;
    char *p4 = strchr(p3, '|');   if (!p4) return false; *p4++ = 0;

    uint8_t be[6];
    if (!osmo_mac_parse(copy, be, NULL)) return false;
    osmo_mac_fmt_be(be, out->mac);
    out->rssi = atoi(p1);
    out->model_id = (uint8_t)strtoul(p2, NULL, 0);
    snprintf(out->model_name, sizeof out->model_name, "%.*s", (int)(sizeof out->model_name - 1), p3);
    snprintf(out->adv_name, sizeof out->adv_name, "%.*s", (int)(sizeof out->adv_name - 1), p4);
    return true;
}

/* Parse CLI output lines:
 *   OK rec=1 bat=84 sd=48200 rec_s=12
 *   ERR not_paired No camera MAC configured
 */
static inline void osmo_parse_cli_output(const char *text, osmo_cli_res_t *r)
{
    memset(r, 0, sizeof *r);
    r->recording = -1;
    r->battery_pct = -1;
    r->sd_mb = -1;
    if (!text || !*text) {
        snprintf(r->err_code, sizeof r->err_code, "no_response");
        snprintf(r->detail, sizeof r->detail, "osmo_action_cli gave no output");
        return;
    }

    /* Scan line by line, keeping the last OK or ERR summary line */
    for (const char *l = text; l && *l; ) {
        const char *nl = strchr(l, '\n');
        size_t len = nl ? (size_t)(nl - l) : strlen(l);
        if (len && l[len - 1] == '\r') len--;
        if (len >= 3 && len < 220) {
            char line[220];
            memcpy(line, l, len);
            line[len] = 0;
            if (!strncmp(line, "OK ", 3) || !strcmp(line, "OK")) {
                r->ok = 1;
                r->err_code[0] = 0;
                const char *p = line + 2;
                const char *k;
                if ((k = strstr(p, "rec=")))    r->recording = atoi(k + 4);
                if ((k = strstr(p, "bat=")))    r->battery_pct = atoi(k + 4);
                if ((k = strstr(p, "sd=")))     r->sd_mb = atoi(k + 3);
                if ((k = strstr(p, "rec_s=")))  r->rec_s = atoi(k + 6);
                if ((k = strstr(p, "msg=")))    snprintf(r->detail, sizeof r->detail, "%.*s", (int)(sizeof r->detail - 1), k + 4);
            } else if (!strncmp(line, "ERR ", 4)) {
                r->ok = 0;
                const char *sp = strchr(line + 4, ' ');
                if (sp) {
                    size_t cl = (size_t)(sp - (line + 4));
                    if (cl >= sizeof r->err_code) cl = sizeof r->err_code - 1;
                    memcpy(r->err_code, line + 4, cl);
                    r->err_code[cl] = 0;
                    snprintf(r->detail, sizeof r->detail, "%.*s", (int)(sizeof r->detail - 1), sp + 1);
                } else {
                    snprintf(r->err_code, sizeof r->err_code, "%.*s", (int)(sizeof r->err_code - 1), line + 4);
                    r->detail[0] = 0;
                }
            }
        }
        l = nl ? nl + 1 : NULL;
    }
    if (!r->ok && !r->err_code[0]) {
        snprintf(r->err_code, sizeof r->err_code, "failed");
        snprintf(r->detail, sizeof r->detail, "BLE command failed");
    }
}

static inline void osmo_format_toast(const osmo_cli_res_t *r, osmo_toast_t *t)
{
    memset(t, 0, sizeof *t);
    if (!r->ok) {
        t->tone = 2;
        if (!strcmp(r->err_code, "not_paired")) {
            snprintf(t->title, sizeof t->title, "ACTION 6 PAIR FIRST");
            snprintf(t->sub, sizeof t->sub, "Open Mods -> Osmo Action 6 -> Scan & Pair");
        } else if (!strcmp(r->err_code, "no_hci0")) {
            snprintf(t->title, sizeof t->title, "ACTION 6 NO BT");
            snprintf(t->sub, sizeof t->sub, "hci0 offline — check Osmo Action 6 -> Probe");
        } else if (!strcmp(r->err_code, "bt_busy")) {
            snprintf(t->title, sizeof t->title, "BT USED BY DJI");
            snprintf(t->sub, sizeof t->sub, "Restart goggles to free bluetoothd");
        } else if (!strcmp(r->err_code, "timeout")) {
            snprintf(t->title, sizeof t->title, "ACTION 6 TIMEOUT");
            snprintf(t->sub, sizeof t->sub, "BLE command timed out");
        } else if (!strcmp(r->err_code, "connect_failed")) {
            snprintf(t->title, sizeof t->title, "ACTION 6 UNREACHABLE");
            snprintf(t->sub, sizeof t->sub, "Keep Action 6 nearby / check BLE awake");
        } else if (!strcmp(r->err_code, "not_installed")) {
            snprintf(t->title, sizeof t->title, "OSMO MOD MISSING");
            snprintf(t->sub, sizeof t->sub, "Enable Osmo Action 6 BLE mod first");
        } else {
            snprintf(t->title, sizeof t->title, "ACTION 6 ERROR");
            snprintf(t->sub, sizeof t->sub, "%s", r->detail[0] ? r->detail : r->err_code);
        }
        return;
    }

    if (r->recording == 1) {
        snprintf(t->title, sizeof t->title, "ACTION 6 REC ON");
        t->tone = 1;
    } else if (r->recording == 0) {
        snprintf(t->title, sizeof t->title, "ACTION 6 STOPPED");
        t->tone = 0;
    } else {
        snprintf(t->title, sizeof t->title, "ACTION 6 OK");
        t->tone = 3;
    }

    if (r->battery_pct >= 0 && r->sd_mb >= 0) {
        snprintf(t->sub, sizeof t->sub, "Bat %d%% · %.1f GB free",
                 r->battery_pct, (double)r->sd_mb / 1024.0);
    } else if (r->battery_pct >= 0) {
        snprintf(t->sub, sizeof t->sub, "Battery %d%%", r->battery_pct);
    } else if (r->detail[0]) {
        snprintf(t->sub, sizeof t->sub, "%s", r->detail);
    } else {
        snprintf(t->sub, sizeof t->sub, "DJI Osmo Action 6 BLE");
    }
}

#endif /* OSMO_LOGIC_H */
