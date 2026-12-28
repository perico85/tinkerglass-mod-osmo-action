/* Host unit tests for mods/osmo_action (osmo_rsdk.h + osmo_logic.h). SPDX-License-Identifier: AGPL-3.0-or-later */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../osmo_logic.h"

static void test_rsdk_golden_and_frames(void)
{
    /* Official DJI R SDK golden frame: 0x1D/0x03 start record seq=0x0001 */
    uint8_t buf[128];
    uint16_t len = 0;
    assert(osmo_build_record(true, 1, buf, sizeof buf, &len));
    assert(len == 27);
    assert(buf[0] == 0xAAu);

    osmo_frame_t f;
    assert(osmo_parse_frame(buf, len, &f) == OSMO_PARSE_OK);
    assert(f.cmd_set == OSMO_SET_CAMERA && f.cmd_id == OSMO_ID_RECORD);
    assert(f.seq == 1 && f.payload_len == 9 && f.payload[4] == 0x00u);

    /* Corrupt 1 byte -> must detect invalid CRC */
    buf[len - 1] ^= 0xFFu;
    assert(osmo_parse_frame(buf, len, &f) == OSMO_PARSE_INVALID);

    /* Action 6 advert detection (Company ID 0x08AA, model 0x18) */
    const uint8_t mfr[6] = { 0xAA, 0x08, 0x18, 0x01, 0x02, 0x03 };
    uint8_t model = 0;
    assert(osmo_detect_mfr_advert(mfr, sizeof mfr, &model));
    assert(model == OSMO_MODEL_ACTION6);
    assert(strcmp(osmo_model_name(model), "Osmo Action 6") == 0);

    /* Wake-on-BLE advert payload layout */
    uint8_t mac_be[6], mac_le[6], wake[OSMO_WAKE_ADV_LEN];
    assert(osmo_mac_parse("AA:BB:CC:DD:EE:FF", mac_be, mac_le));
    assert(mac_be[0] == 0xAA && mac_be[5] == 0xFF);
    assert(mac_le[0] == 0xFF && mac_le[5] == 0xAA);
    assert(osmo_build_wake_advert(mac_le, wake) == 11);
    assert(wake[0] == 10 && wake[1] == 0xFF && wake[2] == 'W' && wake[3] == 'K' && wake[4] == 'P');
    assert(memcmp(wake + 5, mac_le, 6) == 0);

    /* Status Push parse */
    uint8_t stp[40];
    memset(stp, 0, sizeof stp);
    stp[0] = OSMO_MODE_VIDEO;
    stp[1] = OSMO_STATE_RECORDING;
    stp[5] = 0x3Cu; /* 60 s */
    stp[15] = 0x00u; stp[16] = 0x80u; /* 32768 MB */
    stp[37] = 87u; /* 87% battery */
    osmo_status_t st;
    assert(osmo_parse_status(stp, sizeof stp, &st));
    assert(st.status == OSMO_STATE_RECORDING);
    assert(st.record_seconds == 60);
    assert(st.free_sd_mb == 32768);
    assert(st.battery_pct == 87);
}

static void test_config_and_parsing(void)
{
    char tmp[] = "/tmp/osmo_cfg_test_XXXXXX";
    int fd = mkstemp(tmp);
    assert(fd >= 0);
    close(fd);

    osmo_cfg_t c;
    osmo_cfg_defaults(&c);
    snprintf(c.camera_mac, sizeof c.camera_mac, "12:34:56:78:9A:BC");
    c.wake_on_trigger = 0;
    c.auto_hci_up = 1;
    c.hud_toast = 0;
    assert(osmo_cfg_save_file(tmp, &c) == 0);

    osmo_cfg_t c2;
    assert(osmo_cfg_load_file(tmp, &c2) == 0);
    assert(strcmp(c2.camera_mac, "12:34:56:78:9A:BC") == 0);
    assert(c2.wake_on_trigger == 0 && c2.auto_hci_up == 1 && c2.hud_toast == 0);
    unlink(tmp);

    /* Scan line parse */
    osmo_scan_item_t si;
    assert(osmo_parse_scan_line("CAM AA:BB:CC:DD:EE:FF|-47|0x18|Osmo Action 6|OsmoAction6", &si));
    assert(strcmp(si.mac, "AA:BB:CC:DD:EE:FF") == 0);
    assert(si.rssi == -47 && si.model_id == 0x18);
    assert(strcmp(si.model_name, "Osmo Action 6") == 0);

    /* CLI output & toast formatting */
    osmo_cli_res_t r;
    osmo_toast_t t;
    osmo_parse_cli_output("OK rec=1 bat=84 sd=49152 rec_s=5\n", &r);
    assert(r.ok == 1 && r.recording == 1 && r.battery_pct == 84 && r.sd_mb == 49152);
    osmo_format_toast(&r, &t);
    assert(strcmp(t.title, "ACTION 6 REC ON") == 0 && t.tone == 1);
    assert(strstr(t.sub, "84%") != NULL && strstr(t.sub, "48.0 GB") != NULL);

    osmo_parse_cli_output("ERR not_paired No MAC\n", &r);
    assert(r.ok == 0 && strcmp(r.err_code, "not_paired") == 0);
    osmo_format_toast(&r, &t);
    assert(strcmp(t.title, "ACTION 6 PAIR FIRST") == 0 && t.tone == 2);

    /* Cross-mod TG_CONFIG_FILE isolation (e.g. invoked from head_gestures_daemon) */
    char resolved[256];
    osmo_resolve_config_path("head_gestures", "/data/tinkerglass/config/head_gestures.conf",
                             "/data/tinkerglass/config", resolved, sizeof resolved);
    assert(strcmp(resolved, "/data/tinkerglass/config/osmo_action.conf") == 0);
    osmo_resolve_config_path("osmo_action", "/tmp/custom/osmo_action.conf",
                             "/data/tinkerglass/config", resolved, sizeof resolved);
    assert(strcmp(resolved, "/tmp/custom/osmo_action.conf") == 0);
    osmo_resolve_config_path(NULL, NULL, "/data/tinkerglass/config", resolved, sizeof resolved);
    assert(strcmp(resolved, "/data/tinkerglass/config/osmo_action.conf") == 0);
}

int main(void)
{
    test_rsdk_golden_and_frames();
    test_config_and_parsing();
    puts("osmo_action driver OK");
    return 0;
}
