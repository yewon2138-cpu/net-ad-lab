"""
본 실험 결과 → 공개 웹앱용 비식별 데이터 내보내기
=================================================
기존 결과 폴더는 '읽기만' 하고 절대 수정하지 않는다.

사용법 (Windows 명령 프롬프트, net-ad-lab 폴더에서):
    python tools\\export_public_data.py "C:\\netad_project\\results\\run_full_20261128_210000"

결과: net-ad-lab\\data\\ 아래에 공개용 파일 생성
제거하는 정보: IP 주소, 포트 번호, tcp.stream 번호, 캡처 시각(절대 시간), tshark 설치 경로,
              캡처 인터페이스 장치 이름(GUID), 오류 메시지 원문, 원본 PCAPNG 파일
안전 장치: 패킷의 IP 가 모두 127.0.0.1 이 아니면 내보내기를 중단한다.
"""
import json
import os
import shutil
import sys
from datetime import datetime

import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from netad import config as C  # noqa: E402

OUT = os.path.join(ROOT, "data")
FEATURES = C.MODEL_FEATURES
REF = ["client_syn_count", "synack_count", "rst_count", "fin_count", "retrans_count",
       "client_payload", "server_payload", "server_response_time", "mean_ack_rtt",
       "handshake_complete", "server_delay_s", "connected", "client_elapsed_s"]


def rd(run, *p, **kw):
    return pd.read_csv(os.path.join(run, *p), encoding="utf-8-sig", **kw)


def flags_str(r):
    f = [n for n, c in [("SYN", "syn"), ("ACK", "ack"), ("PSH", "psh"), ("FIN", "fin"), ("RST", "rst")] if r[c] == 1]
    return ",".join(f) if f else "-"


def main(run):
    run = os.path.abspath(run)
    if not os.path.isdir(os.path.join(run, "data")):
        sys.exit(f"[오류] 결과 폴더가 아닙니다: {run}")
    os.makedirs(OUT, exist_ok=True)

    # ── 1) 흐름 특징 ─────────────────────────────────────────
    fl = rd(run, "data", "flow_features_labeled.csv").sort_values("exp_order").reset_index(drop=True)
    fl["flow_id"] = [f"F{i:03d}" for i in fl["exp_order"]]
    key = fl[["capture_file", "client_port", "flow_id", "group", "condition"]]
    pub = fl[["flow_id", "exp_order", "group", "condition", "role", "label"] + FEATURES +
             [c for c in REF if c in fl.columns]]
    pub.to_csv(os.path.join(OUT, "flows_public.csv"), index=False, encoding="utf-8")

    # ── 2) 패킷 (개인정보 안전 장치 + 비식별) ─────────────────
    pk = rd(run, "data", "packets_all.csv", dtype={"ip.src": str, "ip.dst": str})
    ips = set(pk["ip.src"].dropna().astype(str)) | set(pk["ip.dst"].dropna().astype(str))
    ips.discard("")
    if ips - {"127.0.0.1"}:
        sys.exit(f"[중단] localhost 가 아닌 IP 가 포함되어 있어 공개 데이터로 내보내지 않습니다: {sorted(ips)[:5]}")
    servers = {C.SERVER_PORT, C.CLOSED_PORT}
    pk["client_port"] = np.where(pk["tcp.dstport"].isin(servers), pk["tcp.srcport"], pk["tcp.dstport"])
    pk["direction"] = np.where(pk["tcp.dstport"].isin(servers), "클라이언트→서버", "서버→클라이언트")
    m = pk.merge(key, on=["capture_file", "client_port"], how="inner")
    dropped = len(pk) - len(m)
    m = m.sort_values(["flow_id", "frame.time_relative"])
    g = m.groupby("flow_id")["frame.time_relative"]
    out = pd.DataFrame({
        "flow_id": m["flow_id"], "group": m["group"], "condition": m["condition"],
        "pkt_no": m.groupby("flow_id").cumcount() + 1,
        "t_in_flow": (m["frame.time_relative"] - g.transform("min")).round(6),
        "iat": g.diff().fillna(0).round(6),
        "frame_len": m["frame.len"].astype(int), "direction": m["direction"],
        "tcp_len": m["tcp.len"].astype(int),
        "syn": m["tcp.flags.syn"], "ack": m["tcp.flags.ack"], "rst": m["tcp.flags.reset"],
        "fin": m["tcp.flags.fin"], "psh": m["tcp.flags.push"],
        "retrans": m["is_retrans"], "ack_rtt": m["tcp.analysis.ack_rtt"],
    })
    out["flags"] = out.apply(flags_str, axis=1)
    out.to_csv(os.path.join(OUT, "packets_public.csv"), index=False, encoding="utf-8")

    # ── 3) 원래 실험 결과 (Windows 본 실험에서 계산된 값 그대로) ──
    od = os.path.join(OUT, "original")
    os.makedirs(od, exist_ok=True)
    res = rd(run, "results", "anomaly_detection_results.csv").merge(fl[["exp_order", "flow_id"]], on="exp_order")
    res[["flow_id", "exp_order", "group", "role", "label", "if_predict", "if_decision",
         "if_score_samples", "pred_anomaly", "pred_anomaly_supp"]].to_csv(
        os.path.join(od, "original_results.csv"), index=False, encoding="utf-8")
    ts = rd(run, "results", "troubleshooting_report.csv")
    if len(ts):
        ts = ts.merge(fl[["exp_order", "flow_id"]], on="exp_order")
        ts[["flow_id", "exp_order", "if_decision", "cause_candidates", "evidence",
            "top_deviating_features", "actual_group_for_checking"]].to_csv(
            os.path.join(od, "original_troubleshooting.csv"), index=False, encoding="utf-8")
    shutil.copy(os.path.join(run, "reports", "performance_summary.json"), os.path.join(od, "original_summary.json"))
    v = rd(run, "reports", "validation_trials_vs_flows.csv")
    v.drop(columns=["capture_file"], errors="ignore").to_csv(os.path.join(od, "original_validation.csv"),
                                                           index=False, encoding="utf-8")
    shutil.copy(os.path.join(run, "reports", "experiment_config.json"), os.path.join(od, "experiment_config.json"))
    figd = os.path.join(od, "figures")
    os.makedirs(figd, exist_ok=True)
    for f in sorted(os.listdir(os.path.join(run, "figures"))):
        if f.endswith(".png"):
            shutil.copy(os.path.join(run, "figures", f), os.path.join(figd, f))

    env = json.load(open(os.path.join(run, "reports", "environment_and_versions.json"), encoding="utf-8"))
    safe_env = {k: env.get(k) for k in ["created", "python", "platform", "pandas", "numpy", "scikit_learn",
                                        "matplotlib", "program", "tshark_version", "capture_filter",
                                        "mode", "total_trials"] if k in env}
    meta = dict(exported_at=datetime.now().isoformat(timespec="seconds"),
                source_run=os.path.basename(run), n_flows=int(len(pub)), n_packets=int(len(out)),
                packets_dropped_unmatched=int(dropped), original_environment=safe_env,
                removed_fields=["IP 주소", "포트 번호", "tcp.stream 번호", "절대 캡처 시각", "tshark 경로",
                                "캡처 인터페이스 장치명", "오류 메시지 원문", "원본 PCAPNG"])
    json.dump(meta, open(os.path.join(OUT, "metadata.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    print(f"완료: 흐름 {len(pub)}개, 패킷 {len(out)}개 (매칭 안 된 패킷 {dropped}개 제외)")
    print(f"저장 위치: {OUT}")
    print("확인된 IP:", sorted(ips) or "(없음)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
