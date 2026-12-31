// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * osmo_app.c — Interactive G3 Fusion joystick console UI for DJI Osmo Action 6 BLE.
 *
 * Tabs:
 *   0. Control      — Toggle REC, Start/Stop, Wake (WKP), Sleep, Refresh Status, Probe hci0
 *   1. Scan & Pair  — 5 s BLE scan for DJI cameras (Action 6 / 5 Pro / 4 / Osmo 360) + 1-click Pair
 *   2. Settings     — Wake before REC, Auto-enable hci0, HUD Toast, Head Gestures integration hint
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <libgen.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "tg_contract.h"
#include "tg_ui.h"
#include "tgc.h"
#include "osmo_logic.h"

static volatile sig_atomic_t g_quit = 0;
static void on_sig(int s) { (void)s; g_quit = 1; }

static char g_pool[32][160];
static int g_pi;
static const char *strf(const char *fmt, ...)
{
    char *b = g_pool[g_pi++ & 31];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, 160, fmt, ap);
    va_end(ap);
    return b;
}

static char g_cli_path[320];
static char g_cfg_path[256];
static char g_status_path[300];

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void resolve_paths(const char *argv0)
{
    char cfg_dir[256];
    tgc_path(cfg_dir, sizeof cfg_dir, TG_PATH_CONFIG);
    osmo_resolve_config_path(getenv("TG_MOD_ID"), getenv("TG_CONFIG_FILE"),
                             cfg_dir, g_cfg_path, sizeof g_cfg_path);

    const char *rdir = getenv("TG_RUN_DIR");
    const char *rroot = getenv("TG_RUN_ROOT");
    if (rdir && *rdir)
        snprintf(g_status_path, sizeof g_status_path, "%s/%s", rdir, TG_HOME_STATUS);
    else if (rroot && *rroot)
        snprintf(g_status_path, sizeof g_status_path, "%s/osmo_action/%s", rroot, TG_HOME_STATUS);
    else
        snprintf(g_status_path, sizeof g_status_path, "%s/osmo_action/%s", TG_PATH_RUN, TG_HOME_STATUS);

    char exe[320];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n > 0) {
        exe[n] = 0;
        char *slash = strrchr(exe, '/');
        if (slash) {
            *slash = 0;
            snprintf(g_cli_path, sizeof g_cli_path, "%s/osmo_action_cli", exe);
            return;
        }
    }
    if (argv0 && strchr(argv0, '/')) {
        snprintf(exe, sizeof exe, "%s", argv0);
        char *slash = strrchr(exe, '/');
        if (slash) {
            *slash = 0;
            snprintf(g_cli_path, sizeof g_cli_path, "%s/osmo_action_cli", exe);
            return;
        }
    }
    snprintf(g_cli_path, sizeof g_cli_path, "%s/mods/osmo_action/bin/osmo_action_cli", TG_PATH_CURRENT);
}

static int run_cli(char *out, size_t cap, const char *arg1, const char *arg2)
{
    if (out && cap) out[0] = 0;
    int pipefd[2];
    if (pipe(pipefd) < 0) return -1;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]); close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        if (arg2 && *arg2) execl(g_cli_path, "osmo_action_cli", arg1, arg2, (char *)NULL);
        else execl(g_cli_path, "osmo_action_cli", arg1, (char *)NULL);
        _exit(127);
    }
    close(pipefd[1]);
    int timeout_ms = (arg1 && !strcmp(arg1, "pair")) ? 28000 : 18000;
    int64_t end = now_ms() + timeout_ms;
    size_t pos = 0;
    int timed_out = 0;
    while (pos + 1 < cap && !g_quit) {
        int64_t rem = end - now_ms();
        if (rem <= 0) { timed_out = 1; break; }
        struct pollfd p = { .fd = pipefd[0], .events = POLLIN };
        int pr = poll(&p, 1, rem > 200 ? 200 : (int)rem);
        if (pr == 0) continue;
        if (pr < 0) { if (errno == EINTR) continue; break; }
        ssize_t r = read(pipefd[0], out + pos, cap - 1 - pos);
        if (r <= 0) break;
        pos += (size_t)r;
    }
    if (out && cap) out[pos] = 0;
    close(pipefd[0]);

    int st = 0;
    if (timed_out || g_quit) {
        kill(pid, SIGTERM);
        int64_t wend = now_ms() + 1500;
        while (now_ms() < wend && waitpid(pid, &st, WNOHANG) == 0) usleep(25000);
        if (waitpid(pid, &st, WNOHANG) == 0) {
            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
        }
        if (timed_out && out && cap && pos == 0)
            snprintf(out, cap, "ERR timeout BLE command timed out\n");
        return 1;
    }
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

static void show_busy_banner(tg_ui *ui, int tab, const char *title, const char *msg)
{
    tg_ui_item items[2] = {
        { .label = "BLUETOOTH LE IN PROGRESS", .kind = TG_ITEM_HEADER },
        { .label = msg, .detail = "Please wait (do not power off goggles)", .value = "...",
          .kind = TG_ITEM_ROW, .icon = TG_ICON_DEVICES },
    };
    tg_ui_tab tabs[3] = {
        { .label = "Control",     .icon = TG_ICON_DEVICES },
        { .label = "Scan & Pair", .icon = TG_ICON_SIGNAL },
        { .label = "Settings",    .icon = TG_ICON_SETTINGS },
    };
    tg_ui_screen sc = {
        .tabs = tabs, .ntabs = 3, .tab = tab, .focus = 1,
        .head = { .title = title, .status = "BLE Active..." },
        .items = items, .n = 2, .sel = 1,
        .hint = "Working over hci0 BLE...",
    };
    tg_ui_pane(ui, &sc);
    tg_ui_present(ui);
}

int main(int argc, char **argv)
{
    (void)argc;
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    resolve_paths(argv[0]);

    osmo_cfg_t cfg;
    osmo_cfg_load_file(g_cfg_path, &cfg);

    tg_ui *ui = tg_ui_open("osmo_action");
    if (!ui) return 1;
    tg_ui_pointer(ui, 1);
    tg_ui_key_sounds(ui);
    tg_ui_load_palette(ui);

    int tab = cfg.camera_mac[0] ? 0 : 1;
    int focus = 1;
    int sel = 1;
    char note[96] = "";
    int note_fail = 0;

    osmo_cli_res_t last_res;
    memset(&last_res, 0, sizeof last_res);
    last_res.recording = -1;
    last_res.battery_pct = -1;
    last_res.sd_mb = -1;

    osmo_scan_item_t found[16];
    int nfound = 0;

    while (!g_quit) {
        g_pi = 0;
        tg_ui_item items[32];
        int n = 0;

        if (tab == 0) {
            items[n++] = (tg_ui_item){ .label = "PAIRED CAMERA", .kind = TG_ITEM_HEADER };
            items[n++] = (tg_ui_item){
                .label = cfg.camera_mac[0] ? cfg.camera_model : "No Osmo Action 6 paired yet",
                .detail = cfg.camera_mac[0]
                    ? strf("MAC %s · Bat %s · SD %s",
                           cfg.camera_mac,
                           last_res.battery_pct >= 0 ? strf("%d%%", last_res.battery_pct) : "--",
                           last_res.sd_mb >= 0 ? strf("%.1f GB", (double)last_res.sd_mb / 1024.0) : "--")
                    : "Switch to 'Scan & Pair' tab to pair your Action 6 once",
                .value = last_res.recording == 1 ? "REC" : (cfg.camera_mac[0] ? "Ready" : "Unpaired"),
                .kind = TG_ITEM_ROW,
                .icon = TG_ICON_DEVICES,
                .tag = last_res.recording == 1 ? "REC" : NULL,
            };
            items[n++] = (tg_ui_item){ .label = "CAMERA ACTIONS", .kind = TG_ITEM_HEADER };
            items[n++] = (tg_ui_item){
                .label = "Toggle Recording (Start / Stop)",
                .detail = "Wakes sleeping Action 6 if needed and toggles 0x1D/0x03 REC",
                .value = last_res.recording == 1 ? "Stop" : "Start",
                .kind = TG_ITEM_ACTION, .icon = TG_ICON_DISPLAY,
            };
            items[n++] = (tg_ui_item){
                .label = "Wake Camera (BLE WKP Beacon)",
                .detail = "Broadcasts 1.5 s public-MAC Wake-on-BLE packet",
                .value = "Wake",
                .kind = TG_ITEM_ACTION, .icon = TG_ICON_SIGNAL,
            };
            items[n++] = (tg_ui_item){
                .label = "Put Camera to Sleep",
                .detail = "Sends 0x00/0x1A low-power sleep command",
                .value = "Sleep",
                .kind = TG_ITEM_ACTION, .icon = TG_ICON_CLOCK,
            };
            items[n++] = (tg_ui_item){
                .label = "Refresh Live Status (Battery & SD)",
                .detail = "Connects briefly over BLE to read battery % and free microSD",
                .value = "Read",
                .kind = TG_ITEM_ACTION, .icon = TG_ICON_BATTERY,
            };
            items[n++] = (tg_ui_item){
                .label = "Probe Goggles Bluetooth Adapter (hci0)",
                .detail = "Read-only check of kernel BlueZ / Unisoc sprdbt_tty hci0",
                .value = "Probe",
                .kind = TG_ITEM_ACTION, .icon = TG_ICON_INFO,
            };
        } else if (tab == 1) {
            items[n++] = (tg_ui_item){ .label = "DISCOVERY", .kind = TG_ITEM_HEADER };
            items[n++] = (tg_ui_item){
                .label = "Scan Nearby DJI Osmo Cameras (5 s)",
                .detail = "Power on your Action 6 nearby, then select it below to pair",
                .value = nfound ? strf("%d found", nfound) : "Scan",
                .kind = TG_ITEM_ACTION, .icon = TG_ICON_SIGNAL,
            };
            if (nfound > 0) {
                items[n++] = (tg_ui_item){ .label = "DETECTED CAMERAS (OK TO CONNECT)", .kind = TG_ITEM_HEADER };
                for (int i = 0; i < nfound && n < 26; i++) {
                    items[n++] = (tg_ui_item){
                        .label = strf("%s (%s)", found[i].model_name, found[i].adv_name),
                        .detail = strf("MAC %s · Signal %d dBm · Instant BLE connect", found[i].mac, found[i].rssi),
                        .value = !strcmp(found[i].mac, cfg.camera_mac) ? "Linked" : "Connect",
                        .kind = TG_ITEM_ACTION, .icon = TG_ICON_DEVICES,
                    };
                }
            }
            if (cfg.camera_mac[0]) {
                items[n++] = (tg_ui_item){ .label = "PAIRING", .kind = TG_ITEM_HEADER };
                items[n++] = (tg_ui_item){
                    .label = "Forget Paired Camera",
                    .detail = strf("Clears saved MAC %s from osmo_action.conf", cfg.camera_mac),
                    .value = "Clear",
                    .kind = TG_ITEM_ACTION, .icon = TG_ICON_UNINSTALL,
                };
            }
        } else {
            items[n++] = (tg_ui_item){ .label = "BLE PREFERENCES", .kind = TG_ITEM_HEADER };
            items[n++] = (tg_ui_item){
                .label = "Wake Before REC (WKP)",
                .detail = "Send Wake-on-BLE beacon automatically when Action 6 is asleep",
                .value = cfg.wake_on_trigger ? "1" : "0",
                .kind = TG_ITEM_TOGGLE, .icon = TG_ICON_SIGNAL,
            };
            items[n++] = (tg_ui_item){
                .label = "Auto-Enable hci0 Adapter",
                .detail = "Bring up Goggles 3 Bluetooth (hci0) automatically if down",
                .value = cfg.auto_hci_up ? "1" : "0",
                .kind = TG_ITEM_TOGGLE, .icon = TG_ICON_SETTINGS,
            };
            items[n++] = (tg_ui_item){
                .label = "OLED HUD Confirmation Toast",
                .detail = "Show REC / STOPPED / Battery % toast on Head Gesture trigger",
                .value = cfg.hud_toast ? "1" : "0",
                .kind = TG_ITEM_TOGGLE, .icon = TG_ICON_DISPLAY,
            };
            items[n++] = (tg_ui_item){ .label = "HANDS-FREE HEAD GESTURES", .kind = TG_ITEM_HEADER };
            items[n++] = (tg_ui_item){
                .label = "Head Gestures -> Turn Left/Right/Up = Osmo Action 6 REC",
                .detail = "Trigger your Action 6 before takeoff without touching the camera",
                .kind = TG_ITEM_NOTE, .icon = TG_ICON_INFO,
            };
        }

        if (sel >= n) sel = n - 1;
        int valid = tg_ui_move(items, n, sel, 0);
        if (valid >= 0) sel = valid;

        tg_ui_tab tabs[3] = {
            { .label = "Control",     .icon = TG_ICON_DEVICES,  .value = last_res.recording == 1 ? "REC" : NULL },
            { .label = "Scan & Pair", .icon = TG_ICON_SIGNAL,   .value = nfound ? strf("%d", nfound) : NULL },
            { .label = "Settings",    .icon = TG_ICON_SETTINGS, .value = NULL },
        };
        tg_ui_screen sc = {
            .tabs = tabs, .ntabs = 3, .tab = tab, .focus = focus,
            .head = {
                .title = "Osmo Action 6 BLE",
                .status = cfg.camera_mac[0] ? cfg.camera_mac : "Not Paired",
                .note = note[0] ? note : NULL,
                .note_failed = note_fail,
            },
            .items = items, .n = n, .sel = sel,
            .hint = focus ? "OK Run / Toggle   BACK Rail" : "UP/DN Tab   OK / RIGHT Open   BACK Exit",
        };
        tg_ui_pane(ui, &sc);
        tg_ui_present(ui);

        int key = tg_ui_key(ui, 1500);
        if (key == TG_UI_EXIT) break;
        if (key == TG_UI_NONE) continue;
        note[0] = 0; note_fail = 0;

        if (key == TG_UI_POINT || key == TG_UI_CLICK) {
            tg_ui_target hit = tg_ui_hit(ui);
            if (hit.zone == TG_UI_TAB && hit.index >= 0 && hit.index < 3) {
                if (tab != hit.index) { tab = hit.index; sel = 0; }
                focus = (key == TG_UI_CLICK) ? 1 : 0;
                continue;
            }
            if (hit.zone == TG_UI_ITEM && hit.index >= 0 && hit.index < n) {
                focus = 1; sel = hit.index;
                if (key == TG_UI_POINT) continue;
                key = TG_UI_OK;
            } else {
                continue;
            }
        }

        if (!focus) {
            if (key == TG_UI_UP && tab > 0) { tab--; sel = 0; }
            else if (key == TG_UI_DOWN && tab < 2) { tab++; sel = 0; }
            else if (key == TG_UI_OK || key == TG_UI_RIGHT) { focus = 1; sel = 0; }
            else if (key == TG_UI_BACK) break;
            continue;
        }
        if (key == TG_UI_BACK) { focus = 0; continue; }
        if (key == TG_UI_UP || key == TG_UI_DOWN) {
            int nxt = tg_ui_move(items, n, sel, key == TG_UI_DOWN ? 1 : -1);
            if (nxt >= 0) sel = nxt;
            continue;
        }

        char out[2048];
        if (tab == 0 && key == TG_UI_OK) {
            const char *subcmd = NULL;
            const char *bmsg = NULL;
            if (sel == 3)      { subcmd = "toggle"; bmsg = "Toggling Action 6 REC over BLE..."; }
            else if (sel == 4) { subcmd = "wake";   bmsg = "Broadcasting Wake-on-BLE (WKP)..."; }
            else if (sel == 5) { subcmd = "sleep";  bmsg = "Putting Action 6 to sleep..."; }
            else if (sel == 6) { subcmd = "status"; bmsg = "Reading Action 6 battery & SD..."; }
            else if (sel == 7) { subcmd = "probe";  bmsg = "Probing Goggles 3 hci0 Bluetooth..."; }
            if (subcmd) {
                show_busy_banner(ui, tab, "Osmo Action 6 BLE", bmsg);
                run_cli(out, sizeof out, subcmd, NULL);
                osmo_cli_res_t r;
                osmo_parse_cli_output(out, &r);
                if (r.ok && (sel == 3 || sel == 5 || sel == 6)) last_res = r;
                osmo_toast_t t;
                osmo_format_toast(&r, &t);
                snprintf(note, sizeof note, "%s — %s", t.title, t.sub);
                note_fail = !r.ok;
            }
        } else if (tab == 1 && key == TG_UI_OK) {
            if (sel == 1) {
                show_busy_banner(ui, tab, "Scan & Pair", "Starting G3 Bluetooth (hci0) & scanning 6 s...");
                run_cli(out, sizeof out, "scan", "6");
                nfound = 0;
                for (char *l = out; l && *l && nfound < 16; ) {
                    char *nl = strchr(l, '\n');
                    if (nl) *nl = 0;
                    if (osmo_parse_scan_line(l, &found[nfound])) nfound++;
                    l = nl ? nl + 1 : NULL;
                }
                osmo_cli_res_t r;
                osmo_parse_cli_output(out, &r);
                if (!r.ok) {
                    snprintf(note, sizeof note, "Scan failed: %s", r.detail[0] ? r.detail : r.err_code);
                    note_fail = 1;
                } else {
                    snprintf(note, sizeof note, "Scan complete: %d DJI camera(s) found", nfound);
                    note_fail = 0;
                }
            } else if (nfound > 0 && sel >= 3 && sel < 3 + nfound) {
                int idx = sel - 3;
                show_busy_banner(ui, tab, "Connecting...",
                                 strf("Linking %s over BLE (instant, no PIN on Action 6)...", found[idx].mac));
                run_cli(out, sizeof out, "pair", found[idx].mac);
                osmo_cli_res_t r;
                osmo_parse_cli_output(out, &r);
                if (r.ok) {
                    snprintf(cfg.camera_mac, sizeof cfg.camera_mac, "%s", found[idx].mac);
                    snprintf(cfg.camera_model, sizeof cfg.camera_model, "%s", found[idx].model_name);
                    osmo_cfg_save_file(g_cfg_path, &cfg);
                    last_res = r;
                    snprintf(note, sizeof note, "Paired %s (%s)!", cfg.camera_model, cfg.camera_mac);
                    note_fail = 0;
                    tab = 0; sel = 3;
                } else {
                    snprintf(note, sizeof note, "Pair failed: %s", r.detail[0] ? r.detail : r.err_code);
                    note_fail = 1;
                }
            } else if (cfg.camera_mac[0] && sel == (nfound > 0 ? 3 + nfound + 1 : 3)) {
                cfg.camera_mac[0] = 0;
                osmo_cfg_save_file(g_cfg_path, &cfg);
                unlink(g_status_path);
                last_res.recording = -1;
                last_res.battery_pct = -1;
                last_res.sd_mb = -1;
                snprintf(note, sizeof note, "Cleared paired Osmo camera");
            }
        } else if (tab == 2 && (key == TG_UI_OK || key == TG_UI_LEFT || key == TG_UI_RIGHT)) {
            if (sel == 1)      { cfg.wake_on_trigger = !cfg.wake_on_trigger; osmo_cfg_save_file(g_cfg_path, &cfg); }
            else if (sel == 2) { cfg.auto_hci_up = !cfg.auto_hci_up; osmo_cfg_save_file(g_cfg_path, &cfg); }
            else if (sel == 3) { cfg.hud_toast = !cfg.hud_toast; osmo_cfg_save_file(g_cfg_path, &cfg); }
        }
    }

    tg_ui_close(ui);
    return 0;
}
