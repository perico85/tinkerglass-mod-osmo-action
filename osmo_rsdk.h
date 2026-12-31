// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * osmo_rsdk.h — Pure C99 DJI R SDK BLE protocol engine for DJI Osmo Action 6
 *               (also compatible with Osmo Action 4, Osmo Action 5 Pro, Osmo 360).
 *
 * Zero external dependencies — compiles identically on:
 *   - DJI Goggles 3 ARM64 Linux (Android NDK clang, raw BlueZ AF_BLUETOOTH)
 *   - Desktop Linux x86_64/ARM64 (gcc/clang)
 *   - RadioMaster Nomad internal ESP32-C3 Backpack (ESP-IDF / Arduino NimBLE)
 *
 * Protocol facts verified against DJI's official Osmo-GPS-Controller-Demo,
 * triklet/triklet (hardware-tested on Osmo Action 6), and retweakeverything/osmo-action-remote:
 *   - GATT Service:        0xFFF0
 *   - Notify Char (Cam->): 0xFFF4 (enable CCCD 0x2902 = 0x0001; carries 0xAA R SDK + 0x55 DUML)
 *   - Write Char  (->Cam): 0xFFF5 (Write Without Response)
 *   - DJI BLE Company IDs: 0x08AA (wire AA 08), 0xF7AA (wire AA F7)
 *   - Model IDs:           0x14 = Action 4, 0x15 = Action 5 Pro, 0x17 = Osmo 360,
 *                          0x18 = Osmo Action 6 (cameraId 0xFF55), 0x19 = Osmo Nano
 *   - Frame layout (LE):   [0xAA][Ver/Len:2][CmdType:1][Enc:1][Res:3][Seq:2][CRC16:2][CmdSet:1][CmdId:1][Payload...][CRC32:4]
 *   - CRC-16:              Reflected poly 0xA001, init 0x3AA3, no final XOR (over bytes 0..9)
 *   - CRC-32:              Reflected poly 0xEDB88320, init 0x00003AA3, no final XOR (over bytes 0..len-5)
 *   - Wake-on-BLE advert:  [0x0A, 0xFF, 'W', 'K', 'P', mac[0..5]] broadcast from a PUBLIC BLE address.
 */
#ifndef OSMO_RSDK_H
#define OSMO_RSDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define OSMO_GATT_SVC_UUID16     0xFFF0u
#define OSMO_GATT_NOTIFY_UUID16  0xFFF4u
#define OSMO_GATT_WRITE_UUID16   0xFFF5u
#define OSMO_GATT_CCCD_UUID16    0x2902u

#define OSMO_DJI_COMPANY_ID      0x08AAu
#define OSMO_DJI_COMPANY_ID_ALT  0xF7AAu

#define OSMO_MODEL_ACTION4       0x14u
#define OSMO_MODEL_ACTION5_PRO   0x15u
#define OSMO_MODEL_OSMO360       0x17u
#define OSMO_MODEL_ACTION6       0x18u
#define OSMO_MODEL_OSMO_NANO     0x19u

#define OSMO_RSDK_MAGIC          0xAAu
#define OSMO_DUML_MAGIC          0x55u
#define OSMO_RSDK_OVERHEAD       18u

#define OSMO_TYPE_CMD            0x02u   /* response required */
#define OSMO_TYPE_ACK            0x20u   /* response flag */

#define OSMO_SET_GENERAL         0x00u
#define OSMO_ID_KEY_REPORT       0x11u
#define OSMO_ID_CONNECT          0x19u
#define OSMO_ID_POWER            0x1Au

#define OSMO_SET_CAMERA          0x1Du
#define OSMO_ID_STATUS           0x02u
#define OSMO_ID_RECORD           0x03u
#define OSMO_ID_SET_MODE         0x04u
#define OSMO_ID_SUBSCRIBE        0x05u

#define OSMO_VERIFY_RECONNECT    0x00u   /* already paired (no prompt on camera screen) */
#define OSMO_VERIFY_PAIR         0x01u   /* first pairing (camera prompts user to accept) */
#define OSMO_VERIFY_VERDICT      0x02u   /* camera -> controller approval verdict */

#define OSMO_KEY_RECORD          0x01u
#define OSMO_KEY_HIGHLIGHT       0x02u
#define OSMO_KEY_SNAPSHOT        0x03u

#define OSMO_MODE_SLOWMO         0x00u
#define OSMO_MODE_VIDEO          0x01u
#define OSMO_MODE_TIMELAPSE      0x02u
#define OSMO_MODE_PHOTO          0x05u
#define OSMO_MODE_HYPERLAPSE     0x0Au
#define OSMO_MODE_SUPERNIGHT     0x28u

#define OSMO_STATE_SCREEN_OFF    0x00u
#define OSMO_STATE_IDLE          0x01u
#define OSMO_STATE_PLAYBACK      0x02u
#define OSMO_STATE_RECORDING     0x03u
#define OSMO_STATE_PREREC        0x05u

#define OSMO_POWER_NORMAL        0x00u
#define OSMO_POWER_ASLEEP        0x03u

#define OSMO_STATUS_MIN_LEN      38u
#define OSMO_WAKE_ADV_LEN        11u

typedef struct {
    uint8_t        type;
    uint16_t       seq;
    uint8_t        cmd_set;
    uint8_t        cmd_id;
    const uint8_t *payload;
    uint16_t       payload_len;
    uint16_t       frame_len;
} osmo_frame_t;

typedef enum {
    OSMO_PARSE_NONE    = 0,
    OSMO_PARSE_INVALID = 1,
    OSMO_PARSE_OK      = 2
} osmo_parse_res_t;

typedef struct {
    uint8_t  mode;
    uint8_t  status;
    uint8_t  resolution;
    uint8_t  fps_idx;
    uint16_t record_seconds;
    uint32_t free_sd_mb;
    uint32_t remaining_photos;
    uint32_t remaining_seconds;
    uint8_t  power_mode;
    uint8_t  battery_pct;
} osmo_status_t;

static inline uint16_t osmo_rd16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t osmo_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void osmo_wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline uint16_t osmo_crc16(const uint8_t *data, uint16_t len)
{
    uint16_t crc = 0x3AA3u;
    for (uint16_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (uint8_t b = 0; b < 8; b++) {
            crc = (crc & 1u) ? (uint16_t)((crc >> 1) ^ 0xA001u) : (uint16_t)(crc >> 1);
        }
    }
    return crc;
}

static inline uint32_t osmo_crc32(const uint8_t *data, uint16_t len)
{
    uint32_t crc = 0x00003AA3u;
    for (uint16_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (uint8_t b = 0; b < 8; b++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return crc;
}

static inline bool osmo_build_frame(uint8_t type, uint16_t seq, uint8_t cmd_set, uint8_t cmd_id,
                                    const uint8_t *payload, uint8_t payload_len,
                                    uint8_t *out, uint16_t out_cap, uint16_t *out_len)
{
    if (!out || !out_len || (!payload && payload_len > 0)) return false;
    const uint16_t total = (uint16_t)(OSMO_RSDK_OVERHEAD + payload_len);
    if (total > out_cap || total > 0x03FFu) return false;

    out[0] = OSMO_RSDK_MAGIC;
    out[1] = (uint8_t)(total & 0xFFu);
    out[2] = (uint8_t)((total >> 8) & 0x03u);
    out[3] = type;
    out[4] = out[5] = out[6] = out[7] = 0;
    out[8] = (uint8_t)(seq & 0xFFu);
    out[9] = (uint8_t)((seq >> 8) & 0xFFu);

    const uint16_t hcrc = osmo_crc16(out, 10);
    out[10] = (uint8_t)(hcrc & 0xFFu);
    out[11] = (uint8_t)((hcrc >> 8) & 0xFFu);
    out[12] = cmd_set;
    out[13] = cmd_id;
    if (payload_len > 0) memcpy(out + 14, payload, payload_len);

    osmo_wr32(out + total - 4, osmo_crc32(out, (uint16_t)(total - 4)));
    *out_len = total;
    return true;
}

static inline osmo_parse_res_t osmo_parse_frame(const uint8_t *data, uint16_t len, osmo_frame_t *f)
{
    if (!data || !f || len < OSMO_RSDK_OVERHEAD || data[0] != OSMO_RSDK_MAGIC)
        return OSMO_PARSE_NONE;
    const uint16_t total = osmo_rd16(data + 1) & 0x03FFu;
    if (total < OSMO_RSDK_OVERHEAD || total > len)
        return OSMO_PARSE_NONE;
    if (osmo_crc16(data, 10) != osmo_rd16(data + 10) ||
        osmo_crc32(data, (uint16_t)(total - 4)) != osmo_rd32(data + total - 4)) {
        memset(f, 0, sizeof *f);
        return OSMO_PARSE_INVALID;
    }
    f->type        = data[3];
    f->seq         = osmo_rd16(data + 8);
    f->cmd_set     = data[12];
    f->cmd_id      = data[13];
    f->payload     = data + 14;
    f->payload_len = (uint16_t)(total - OSMO_RSDK_OVERHEAD);
    f->frame_len   = total;
    return OSMO_PARSE_OK;
}

/* Deterministic controller device ID derived from local BLE MAC (big-endian bytes [0..5]). */
static inline uint32_t osmo_device_id_from_mac(const uint8_t mac_be[6])
{
    return 0x47330000u | ((uint32_t)mac_be[4] << 8) | (uint32_t)mac_be[5];
}

/* Build 0x00/0x19 Connection Request (verify_mode = OSMO_VERIFY_PAIR or OSMO_VERIFY_RECONNECT). */
static inline bool osmo_build_connect_req(uint32_t device_id, const uint8_t local_mac_be[6],
                                          uint8_t verify_mode, uint16_t verify_code, uint16_t seq,
                                          uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    if (!local_mac_be) return false;
    uint8_t p[33];
    memset(p, 0, sizeof p);
    osmo_wr32(p, device_id);
    p[4] = 6;
    memcpy(p + 5, local_mac_be, 6);
    p[26] = verify_mode;
    p[27] = (uint8_t)(verify_code & 0xFFu);
    p[28] = (uint8_t)((verify_code >> 8) & 0xFFu);
    return osmo_build_frame(OSMO_TYPE_CMD, seq, OSMO_SET_GENERAL, OSMO_ID_CONNECT, p, sizeof p, out, cap, out_len);
}

/* Build 0x00/0x19 Connection Response ACK echoing camera's verify_mode=2 verdict seq. */
static inline bool osmo_build_connect_ack(uint32_t device_id, uint16_t camera_seq,
                                          uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    uint8_t p[9];
    memset(p, 0, sizeof p);
    osmo_wr32(p, device_id);
    return osmo_build_frame(OSMO_TYPE_ACK, camera_seq, OSMO_SET_GENERAL, OSMO_ID_CONNECT, p, sizeof p, out, cap, out_len);
}

static inline bool osmo_parse_connect_verdict(const osmo_frame_t *f, uint32_t *camera_id, bool *allowed)
{
    if (!f || f->cmd_set != OSMO_SET_GENERAL || f->cmd_id != OSMO_ID_CONNECT) return false;
    if (f->payload_len < 29 || f->payload[26] != OSMO_VERIFY_VERDICT) return false;
    if (camera_id) *camera_id = osmo_rd32(f->payload);
    if (allowed) *allowed = osmo_rd16(f->payload + 27) == 0u;
    return true;
}

/* Build 0x1D/0x05 Status Push Subscribe (periodic + on-change at 2 Hz). */
static inline bool osmo_build_subscribe(uint16_t seq, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    static const uint8_t p[6] = { 0x03, 0x14, 0x00, 0x00, 0x00, 0x00 };
    return osmo_build_frame(OSMO_TYPE_CMD, seq, OSMO_SET_CAMERA, OSMO_ID_SUBSCRIBE, p, sizeof p, out, cap, out_len);
}

/* Build 0x1D/0x03 Start (start=true) or Stop (start=false) Recording. */
static inline bool osmo_build_record(bool start, uint16_t seq, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    uint8_t p[9] = { 0x00, 0x00, 0xFF, 0x33, (uint8_t)(start ? 0x00u : 0x01u), 0, 0, 0, 0 };
    return osmo_build_frame(OSMO_TYPE_CMD, seq, OSMO_SET_CAMERA, OSMO_ID_RECORD, p, sizeof p, out, cap, out_len);
}

/* Build 0x1D/0x04 Switch Camera Mode (OSMO_MODE_VIDEO / OSMO_MODE_PHOTO / etc.). */
static inline bool osmo_build_set_mode(uint8_t mode, uint16_t seq, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    uint8_t p[9] = { 0x00, 0x00, 0x33, 0xFF, mode, 0x01, 0x47, 0x39, 0x36 };
    return osmo_build_frame(OSMO_TYPE_CMD, seq, OSMO_SET_CAMERA, OSMO_ID_SET_MODE, p, sizeof p, out, cap, out_len);
}

/* Build 0x00/0x11 Key Report (OSMO_KEY_RECORD toggle, OSMO_KEY_HIGHLIGHT, OSMO_KEY_SNAPSHOT). */
static inline bool osmo_build_key(uint8_t key, uint16_t seq, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    const uint8_t p[4] = { key, 0x01, 0x00, 0x00 };
    return osmo_build_frame(OSMO_TYPE_CMD, seq, OSMO_SET_GENERAL, OSMO_ID_KEY_REPORT, p, sizeof p, out, cap, out_len);
}

/* Build 0x00/0x1A Sleep Command (puts camera to low-power sleep; wake via osmo_build_wake_advert). */
static inline bool osmo_build_sleep(uint16_t seq, uint8_t *out, uint16_t cap, uint16_t *out_len)
{
    const uint8_t p[1] = { OSMO_POWER_ASLEEP };
    return osmo_build_frame(OSMO_TYPE_CMD, seq, OSMO_SET_GENERAL, OSMO_ID_POWER, p, sizeof p, out, cap, out_len);
}

/* Parse 0x1D/0x02 Status Push payload (requires >= 38 bytes). */
static inline bool osmo_parse_status(const uint8_t *payload, uint16_t len, osmo_status_t *st)
{
    if (!payload || !st || len < OSMO_STATUS_MIN_LEN) return false;
    st->mode              = payload[0];
    st->status            = payload[1];
    st->resolution        = payload[2];
    st->fps_idx           = payload[3];
    st->record_seconds    = osmo_rd16(payload + 5);
    st->free_sd_mb        = osmo_rd32(payload + 15);
    st->remaining_photos  = osmo_rd32(payload + 19);
    st->remaining_seconds = osmo_rd32(payload + 23);
    st->power_mode        = payload[28];
    st->battery_pct       = payload[37];
    return true;
}

/* Build 11-byte BLE Wake-on-Advertising AD element for a paired Osmo Action 5 Pro / 6.
 * IMPORTANT: Must be broadcast using a PUBLIC BLE address (Linux HCI / ESP32), NOT Android random!
 * `camera_mac_le` is the camera's 6-byte BLE MAC in wire (little-endian) order as seen in HCI. */
static inline uint8_t osmo_build_wake_advert(const uint8_t camera_mac_le[6], uint8_t out[OSMO_WAKE_ADV_LEN])
{
    out[0] = OSMO_WAKE_ADV_LEN - 1u; /* AD length = 10 */
    out[1] = 0xFFu;                  /* AD type: Manufacturer Specific Data */
    out[2] = 'W';
    out[3] = 'K';
    out[4] = 'P';
    memcpy(out + 5, camera_mac_le, 6);
    return OSMO_WAKE_ADV_LEN;
}

/* Detect a DJI Osmo camera inside a raw BLE Manufacturer Specific Data payload (starting at Company ID). */
static inline bool osmo_detect_mfr_advert(const uint8_t *mfr, uint8_t len, uint8_t *out_model)
{
    if (!mfr || len < 3) return false;
    const uint16_t cid = osmo_rd16(mfr);
    if (cid != OSMO_DJI_COMPANY_ID && cid != OSMO_DJI_COMPANY_ID_ALT) return false;
    if (out_model) *out_model = mfr[2];
    return true;
}

static inline const char *osmo_model_name(uint8_t model)
{
    switch (model) {
    case OSMO_MODEL_ACTION4:     return "Osmo Action 4";
    case OSMO_MODEL_ACTION5_PRO: return "Osmo Action 5 Pro";
    case OSMO_MODEL_OSMO360:     return "Osmo 360";
    case OSMO_MODEL_ACTION6:     return "Osmo Action 6";
    case OSMO_MODEL_OSMO_NANO:   return "Osmo Nano";
    default:                     return "DJI Osmo (unknown)";
    }
}

/* ---- Strict ATT Discovery Response Parsers (Bluetooth Core Spec Vol 3 Part F) ----
 * Reject zero/wrong item sizes, unknown formats, and backwards or duplicate handles so a
 * faulty or malicious BLE peer can never induce an infinite loop or OOB read. */

/* Parse ATT Read By Group Type Response (0x11) searching for Primary Service 0xFFF0.
 * Returns: 1 = found (svc_start/svc_end set), 0 = valid page, not found (*next_h > cur_h),
 *         -1 = malformed or end of valid range. */
static inline int osmo_att_parse_read_by_grp(const uint8_t *rsp, int n, uint32_t cur_h,
                                             uint16_t *svc_start, uint16_t *svc_end,
                                             uint32_t *next_h)
{
    if (!rsp || n < 2 || rsp[0] != 0x11u || cur_h < 1u || cur_h > 0xFFFFu) return -1;
    const uint8_t item_len = rsp[1];
    if (item_len != 6u && item_len != 20u) return -1;
    if (n - 2 < (int)item_len) return -1;

    uint32_t prev_end = cur_h - 1u;
    int count = 0;
    for (int off = 2; off + (int)item_len <= n; off += (int)item_len) {
        uint16_t s = osmo_rd16(rsp + off);
        uint16_t e = osmo_rd16(rsp + off + 2);
        if ((uint32_t)s < cur_h || (uint32_t)s <= prev_end || e < s) return -1;
        prev_end = e;
        count++;
        if (item_len == 6u && osmo_rd16(rsp + off + 4) == OSMO_GATT_SVC_UUID16) {
            if (svc_start) *svc_start = s;
            if (svc_end)   *svc_end   = e;
            return 1;
        }
    }
    if (count == 0 || prev_end < cur_h) return -1;
    if (next_h) *next_h = prev_end + 1u;
    return 0;
}

/* Parse ATT Read By Type Response (0x09) for Characteristic Declarations (0x2803) inside [cur_h, svc_end].
 * Returns: 0 = valid page (*next_h > cur_h), -1 = malformed. */
static inline int osmo_att_parse_read_by_type(const uint8_t *rsp, int n, uint32_t cur_h,
                                              uint16_t svc_end,
                                              uint16_t *h_fff4, uint16_t *h_fff5,
                                              uint32_t *next_h)
{
    if (!rsp || n < 2 || rsp[0] != 0x09u || cur_h < 1u || cur_h > (uint32_t)svc_end) return -1;
    const uint8_t item_len = rsp[1];
    if (item_len != 7u && item_len != 21u) return -1;
    if (n - 2 < (int)item_len) return -1;

    uint32_t prev_decl = cur_h - 1u;
    int count = 0;
    for (int off = 2; off + (int)item_len <= n; off += (int)item_len) {
        uint16_t decl = osmo_rd16(rsp + off);
        uint16_t valh = osmo_rd16(rsp + off + 3);
        if ((uint32_t)decl < cur_h || decl > svc_end || (uint32_t)decl <= prev_decl) return -1;
        prev_decl = decl;
        count++;
        if (item_len == 7u && valh > decl && valh <= svc_end) {
            uint16_t uuid = osmo_rd16(rsp + off + 5);
            if (uuid == OSMO_GATT_NOTIFY_UUID16 && h_fff4) *h_fff4 = valh;
            if (uuid == OSMO_GATT_WRITE_UUID16  && h_fff5) *h_fff5 = valh;
        }
    }
    if (count == 0 || prev_decl < cur_h) return -1;
    if (next_h) *next_h = prev_decl + 1u;
    return 0;
}

/* Parse ATT Find Information Response (0x05) searching for CCCD (0x2902) inside [cur_h, svc_end].
 * Returns: 1 = found (*h_cccd set), 0 = valid page, not found (*next_h > cur_h), -1 = malformed. */
static inline int osmo_att_parse_find_info(const uint8_t *rsp, int n, uint32_t cur_h,
                                           uint16_t svc_end,
                                           uint16_t *h_cccd, uint32_t *next_h)
{
    if (!rsp || n < 2 || rsp[0] != 0x05u || cur_h < 1u || cur_h > (uint32_t)svc_end) return -1;
    const uint8_t fmt = rsp[1];
    if (fmt != 1u && fmt != 2u) return -1;
    const int step = (fmt == 1u) ? 4 : 18;
    if (n - 2 < step) return -1;

    uint32_t prev_dh = cur_h - 1u;
    int count = 0;
    for (int off = 2; off + step <= n; off += step) {
        uint16_t dh = osmo_rd16(rsp + off);
        if ((uint32_t)dh < cur_h || dh > svc_end || (uint32_t)dh <= prev_dh) return -1;
        prev_dh = dh;
        count++;
        if (fmt == 1u && osmo_rd16(rsp + off + 2) == OSMO_GATT_CCCD_UUID16) {
            if (h_cccd) *h_cccd = dh;
            return 1;
        }
    }
    if (count == 0 || prev_dh < cur_h) return -1;
    if (next_h) *next_h = prev_dh + 1u;
    return 0;
}

#endif /* OSMO_RSDK_H */
