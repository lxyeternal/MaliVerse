"""Tier-1 rules, split by measured precision into two actions:

  block_rules  -> verdict BLOCK   (precision >= ~0.97 on 12.9k pooled benign: auto-block safe)
  review_rules -> verdict REVIEW  (precision ~0.85-0.95: real-malware-heavy but too noisy to
                                   auto-block; force into the human/LLM queue instead of ALLOW)

Both are pure functions feature_dict -> {name: bool}, shared verbatim by evaluate and scan so
deployed behaviour matches measured numbers. Recall beyond these is the Tier-2 ML model's job,
and every BLOCK/REVIEW is explained by the Tier-3 LLM.
"""
from __future__ import annotations


def g(f, key, default=0):
    v = f.get(key, default)
    return default if v is None else v


# ------------------------------- PyPI -------------------------------

def _pypi(f):
    small = g(f, 'meta_n_py') <= 3
    smallish = g(f, 'meta_n_py') <= 8
    exec_cap = g(f, 'cap_PROC_EXEC') > 0 or g(f, 'cap_DYN_EXEC') > 0 or g(f, 'cap_NET') > 0 or g(f, 'cap_PIP') > 0
    obf = (g(f, 'obf_n_getattr_builtins') > 0
           or (g(f, 'obf_n_chr_join') >= 3 and g(f, 'obf_n_bitshift') > 20)
           or (g(f, 'obf_n_nonascii_ident') > 5 and (g(f, 'obf_n_bitshift') > 20 or g(f, 'obf_n_chr_join') > 0
                                                      or g(f, 'cap_DYN_EXEC') > 0 or g(f, 'cap_DECODE') > 0)))
    strong_ioc = (g(f, 'str_webhook_domains') > 0 or g(f, 'str_ip_url') > 0 or g(f, 'rec_url') > 0
                  or g(f, 'rec_webhook') > 0 or g(f, 'str_discord_token') > 0)
    inst_exec = g(f, 'inst_NET') > 0 or g(f, 'inst_PROC_EXEC') > 0 or g(f, 'inst_DYN_EXEC') > 0
    block = {
        'S1_obfuscated_and_exec': obf and exec_cap and small and (g(f, 'rec_susp_kw') > 0 or strong_ioc or g(f, 'obf_n_getattr_builtins') > 1),
        'S2_packed_payload_is_code': (g(f, 'rec_download_exec') > 0 or g(f, 'rec_webhook') > 0 or (g(f, 'rec_susp_kw') > 0 and g(f, 'cap_DYN_EXEC') > 0)) and smallish,
        'S3_code_string_dropped': g(f, 'str_code_in_string') > 0 and g(f, 'inst_FS_WRITE') > 0 and g(f, 'inst_PROC_EXEC') > 0 and small and (g(f, 'str_hide_window') > 0 or strong_ioc or g(f, 'rec_susp_kw') > 0),
        'S4_install_time_network_ioc': inst_exec and smallish and (strong_ioc or g(f, 'str_hide_window') > 0 or g(f, 'str_download_exec') > 0),
        'S5_install_time_sysinfo_exfil': g(f, 'inst_NET') > 0 and (g(f, 'inst_SYSINFO') + g(f, 'inst_ENV') > 0) and g(f, 'flow_sysinfo_to_net') > 0 and (strong_ioc or smallish),
        'S6_reverse_shell_or_persist': ((g(f, 'str_reverse_shell') > 0) or (g(f, 'str_persistence') > 0 and g(f, 'str_hide_window') > 0 and strong_ioc)) and (g(f, 'cap_PROC_EXEC') > 0 or g(f, 'cap_NET') > 0) and small,
        # Dropper/loader shape, IOC-free: two of decode/download/dynamic-exec plus a stealth
        # marker in ONE file of a tiny package. Measured 2026-09-20: recovers 5/65 OSV
        # misses (the laycot/process-mite/swnwall family) at 0.67% FP on recent ALLOWs.
        'S9_loader_stealth_shape': g(f, 'shape_loader_stealth_same') > 0 and g(f, 'shape_n_code_files') <= 8,
    }
    review = {
        'R6_decode_to_exec': g(f, 'flow_decode_to_exec') > 0,   # P=0.986 pooled but hits versioneer/oletools
        'R1_download_write_exec': g(f, 'flow_download_write_exec') > 0,             # P=0.90
        'R2_net_to_exec': g(f, 'flow_net_to_exec') > 0,                            # P=0.73
        'R3_exfil_to_ioc': (g(f, 'str_webhook_domains') > 0 or g(f, 'rec_webhook') > 0) and ((g(f, 'cap_SYSINFO') + g(f, 'cap_ENV')) > 0),  # P=0.85
        'R4_reverse_shell_any': g(f, 'str_reverse_shell') > 0 and (g(f, 'cap_PROC_EXEC') > 0 or g(f, 'cap_NET') > 0),
        'R5_raw_ip_c2': g(f, 'str_ip_url') > 0 and g(f, 'cap_NET') > 0,             # P=0.76
    }
    return block, review


# ------------------------------- npm -------------------------------

def _npm(f):
    hook = g(f, 'meta_has_install_hook') > 0
    benign_tool = g(f, 'hook_benign_tool') > 0
    small = g(f, 'meta_n_files') <= 8
    ioc = (g(f, 'str_webhook_domains') > 0 or g(f, 'str_ip_url') > 0 or g(f, 'hook_webhook') > 0
           or g(f, 'rec_webhook') > 0 or g(f, 'str_discord_token') > 0)
    block = {
        'S1_hook_cmd_malicious': hook and not benign_tool and (g(f, 'hook_shell') > 0 or g(f, 'hook_ip') > 0 or g(f, 'hook_b64') > 0 or g(f, 'hook_pipe_exec') > 0 or g(f, 'hook_pat_reverse_shell') > 0 or g(f, 'hook_webhook') > 0 or g(f, 'hook_url') > 0),
        'S2_exfil_flow': (g(f, 'flow_sysinfo_to_net') > 0 or g(f, 'flow_encode_exfil') > 0 or g(f, 'flow_envserialize_to_net') > 0) and ioc,
        'S3_packed_payload_is_code': (g(f, 'rec_download_exec') > 0 or g(f, 'rec_webhook') > 0 or (g(f, 'rec_susp_kw') > 2 and g(f, 'cap_DYN_EXEC') > 0)) and small,
        'S4_reverse_shell': g(f, 'str_reverse_shell') > 0 and (g(f, 'cap_PROC_EXEC') > 0 or g(f, 'cap_MOD_PROC_EXEC') > 0 or g(f, 'cap_NET') > 0) and small,
        'S5_obfuscated_payload': g(f, 'obf_n_hex_ident') > 30 and g(f, 'rec_susp_kw') > 0 and small,
        'S6_exfil_to_ioc': ((g(f, 'cap_SYSINFO') + g(f, 'cap_ENV')) > 0) and g(f, 'cap_NET') > 0 and (g(f, 'str_webhook_domains') > 0 or g(f, 'hook_webhook') > 0 or g(f, 'rec_webhook') > 0),  # P=0.98
        'S8_discord_token': g(f, 'str_discord_token') > 0,                          # P=1.0
        # Dropper/loader shape, IOC-free (see the pypi twin). All 8 measured FPs were npm,
        # so the size cap matters here.
        'S9_loader_stealth_shape': g(f, 'shape_loader_stealth_same') > 0 and g(f, 'shape_n_code_files') <= 8,
    }
    review = {
        'R4_raw_ip_c2': g(f, 'str_ip_url') > 0 and g(f, 'cap_NET') > 0,   # P=0.94, 1 top5000 FP
        'R1_reverse_shell_any': g(f, 'str_reverse_shell') > 0 and (g(f, 'cap_PROC_EXEC') > 0 or g(f, 'cap_MOD_PROC_EXEC') > 0 or g(f, 'cap_NET') > 0),
        'R2_webhook_c2': (g(f, 'str_webhook_domains') > 0 or g(f, 'hook_webhook') > 0),   # P=0.97 but broader
        'R3_net_to_exec': g(f, 'flow_net_to_exec') > 0,
    }
    return block, review


def _split(f, eco):
    return _pypi(f) if eco == 'pypi' else _npm(f)


def block_rules(f, eco):
    return _split(f, eco)[0]


def review_rules(f, eco):
    return _split(f, eco)[1]


def fired(f, eco):
    """Block-rule names that fired (BLOCK verdict)."""
    return [k for k, v in block_rules(f, eco).items() if v]


def review_fired(f, eco):
    """Review-rule names that fired (force REVIEW even if the ML score is low)."""
    return [k for k, v in review_rules(f, eco).items() if v]


RULE_DESC = {
    'S1_obfuscated_and_exec': 'Obfuscated code (builtins-getattr / chr-join / bit-shift / CJK) + execution, tiny package, with a payload/IOC',
    'S2_packed_payload_is_code': 'Decoded/compressed constant is a payload (download/exec/webhook) or is eval\'d',
    'S3_code_string_dropped': 'Install-time code writes a code string to a file and executes/hides it',
    'S4_install_time_network_ioc': 'Install-time network/exec with a suspicious host/IP/hidden-window, small package',
    'S5_install_time_sysinfo_exfil': 'Install-time system/env info flows into a network call',
    'S6_reverse_shell_or_persist': 'Reverse-shell / hidden persistence with execution, small package',
    'S7_decode_to_exec': 'Decoded/compressed constant fed into exec/eval (loader)',
    'S1_hook_cmd_malicious': 'Install hook command runs shell / raw IP / base64 / pipe / reverse shell / webhook',
    'S2_exfil_flow': 'Host/env info flows into a network call to a suspicious endpoint',
    'S3_packed_payload_is_code': 'Decoded constant is a payload or is eval\'d',
    'S4_reverse_shell': 'Reverse-shell strings backed by an execution/network capability, small package',
    'S5_obfuscated_payload': '_0x-obfuscated code that decodes to a payload, small (non-vendored) package',
    'S6_exfil_to_ioc': 'Host/env collection + network + a webhook/collaborator endpoint (data exfiltration)',
    'S7_raw_ip_c2': 'Hardcoded raw public IP used with a network capability',
    'S8_discord_token': 'Stolen Discord token exfiltration',
    'S9_loader_stealth_shape': 'Loader shape: decode/download/dynamic-exec together with a stealth marker in one file of a tiny package',
    'R1_download_write_exec': 'Download → write-to-disk → execute (dropper chain)',
    'R2_net_to_exec': 'Network response fed into exec/eval (possible remote loader)',
    'R3_exfil_to_ioc': 'Host/env collection with a webhook/collaborator endpoint',
    'R4_reverse_shell_any': 'Reverse-shell strings with an execution/network capability',
    'R5_raw_ip_c2': 'Hardcoded raw public IP used with a network capability',
    'R6_decode_to_exec': 'Decoded/compressed constant fed into exec/eval (loader)',
    'R4_raw_ip_c2': 'Hardcoded raw public IP used with a network capability',
    'R1_reverse_shell_any': 'Reverse-shell strings with an execution/network capability',
    'R2_webhook_c2': 'Webhook/collaborator endpoint present',
    'R3_net_to_exec': 'Network response fed into exec/Function (possible remote loader)',
}
