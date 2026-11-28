"""패킷 CSV → TCP 흐름(연결 시도 1회) 단위 특징 집계 + 실험 로그 매칭 검증"""
import numpy as np
import pandas as pd

from . import config as C

BOOL_FIELDS = ["tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset",
               "tcp.flags.fin", "tcp.flags.push"]

MISSING_VALUE_RULES = {
    "tcp.flags.*": "빈 값/'False'/'0' → 0, 'True'/'1' → 1. 플래그 필드가 비어 있으면 해당 플래그가 없는 것으로 본다.",
    "tcp.analysis.retransmission": "Wireshark 가 재전송으로 판단한 패킷에만 값이 있음. 비어 있으면 0(재전송 아님).",
    "tcp.analysis.ack_rtt": "데이터를 확인(ACK)하는 패킷에만 값이 있음. 비어 있으면 NaN 으로 두고 평균에서 제외. 흐름 전체에 값이 없으면 mean_ack_rtt=NaN (모델 입력에는 사용하지 않음).",
    "tcp.len": "비어 있으면 0 바이트.",
    "std_pkt_len": "패킷이 1개뿐이면 표준편차 0.",
    "mean_iat/max_iat": "패킷이 1개뿐이면 간격이 없으므로 0.",
    "server_response_time": "요청/응답 페이로드가 모두 있어야 계산 가능. 연결 실패처럼 데이터가 없으면 NaN (트러블슈팅 참고용, 모델 입력 아님).",
}


def _to01(s):
    s = s.astype(str).str.strip().str.lower()
    return s.isin(["1", "true", "yes", "set"]).astype(int)


def load_packets(csv_path, capture_file):
    df = pd.read_csv(csv_path, dtype=str, keep_default_na=False)
    if df.empty:
        return df
    df["capture_file"] = capture_file
    for col in ["frame.number", "frame.len", "tcp.stream", "tcp.srcport", "tcp.dstport"]:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df["frame.time_relative"] = pd.to_numeric(df["frame.time_relative"], errors="coerce")
    df["tcp.len"] = pd.to_numeric(df["tcp.len"], errors="coerce").fillna(0)
    for col in BOOL_FIELDS:
        df[col] = _to01(df[col]) if col in df else 0
    df["is_retrans"] = (df["tcp.analysis.retransmission"].astype(str).str.strip() != "").astype(int)
    df["tcp.analysis.ack_rtt"] = pd.to_numeric(df["tcp.analysis.ack_rtt"], errors="coerce")
    df = df.dropna(subset=["tcp.stream", "tcp.srcport", "tcp.dstport"])
    return df


def _client_port_of_stream(g):
    syn = g[(g["tcp.flags.syn"] == 1) & (g["tcp.flags.ack"] == 0)]
    if len(syn):
        return int(syn.iloc[0]["tcp.srcport"])
    server_ports = {C.SERVER_PORT, C.CLOSED_PORT}
    for p in list(g["tcp.srcport"]) + list(g["tcp.dstport"]):
        if int(p) not in server_ports:
            return int(p)
    return int(g.iloc[0]["tcp.srcport"])


def aggregate_flows(pk):
    """연결 시도 1회 = (캡처 파일, 클라이언트 출발 포트).
    Windows 는 거부된 연결에 SYN 을 재시도하며 Wireshark 가 이를 별도 tcp.stream 으로
    나눌 수 있으므로, 같은 출발 포트의 stream 들을 하나의 실험 단위로 합친다."""
    pk = pk.copy()
    cport = pk.groupby(["capture_file", "tcp.stream"]).apply(_client_port_of_stream)
    cport.name = "client_port"
    pk = pk.join(cport, on=["capture_file", "tcp.stream"])
    rows = []
    for (cf, cp), g in pk.groupby(["capture_file", "client_port"]):
        g = g.sort_values("frame.time_relative")
        n = len(g)
        t = g["frame.time_relative"].to_numpy()
        lens = g["frame.len"].to_numpy(dtype=float)
        iat = np.diff(t) if n > 1 else np.array([0.0])
        from_client = g["tcp.srcport"] == cp
        cpay = g[from_client & (g["tcp.len"] > 0)]
        spay = g[(~from_client) & (g["tcp.len"] > 0)]
        if len(cpay) and len(spay):
            later = spay[spay["frame.time_relative"] >= cpay["frame.time_relative"].iloc[-1]]
            srt = (later["frame.time_relative"].iloc[0] - cpay["frame.time_relative"].iloc[-1]) if len(later) else np.nan
        else:
            srt = np.nan
        rows.append(dict(
            capture_file=cf, client_port=int(cp),
            tcp_streams=";".join(str(int(s)) for s in sorted(g["tcp.stream"].unique())),
            ip_pair=";".join(sorted(set(g["ip.src"]) | set(g["ip.dst"]))) if "ip.src" in g else "",
            server_port=int(g.loc[from_client, "tcp.dstport"].iloc[0]) if from_client.any() else -1,
            first_time=float(t[0]),
            # ── 모델 입력 특징 ──
            pkt_count=n,
            mean_pkt_len=float(lens.mean()),
            std_pkt_len=float(lens.std()) if n > 1 else 0.0,
            duration=float(t[-1] - t[0]),
            mean_iat=float(iat.mean()) if n > 1 else 0.0,
            max_iat=float(iat.max()) if n > 1 else 0.0,
            syn_ratio=g["tcp.flags.syn"].mean(),
            ack_ratio=g["tcp.flags.ack"].mean(),
            rst_ratio=g["tcp.flags.reset"].mean(),
            fin_ratio=g["tcp.flags.fin"].mean(),
            retrans_ratio=g["is_retrans"].mean(),
            total_payload=float(g["tcp.len"].sum()),
            payload_pkt_ratio=float((g["tcp.len"] > 0).mean()),
            # ── 트러블슈팅/통계 참고용 (모델 입력 아님) ──
            client_syn_count=int(((g["tcp.flags.syn"] == 1) & (g["tcp.flags.ack"] == 0)).sum()),
            synack_count=int(((g["tcp.flags.syn"] == 1) & (g["tcp.flags.ack"] == 1)).sum()),
            rst_count=int(g["tcp.flags.reset"].sum()),
            fin_count=int(g["tcp.flags.fin"].sum()),
            retrans_count=int(g["is_retrans"].sum()),
            client_payload=float(cpay["tcp.len"].sum()),
            server_payload=float(spay["tcp.len"].sum()),
            server_response_time=float(srt) if srt == srt else np.nan,
            mean_ack_rtt=float(g["tcp.analysis.ack_rtt"].mean()) if g["tcp.analysis.ack_rtt"].notna().any() else np.nan,
        ))
    fl = pd.DataFrame(rows)
    fl["handshake_complete"] = (fl["synack_count"] > 0).astype(int)
    return fl


def match_with_log(flows, log_df):
    """실험 로그와 흐름을 (캡처 파일, 클라이언트 포트)로 정확히 매칭하고 검증 결과를 만든다."""
    log_df = log_df.copy()
    log_df["client_port"] = log_df["client_port"].astype(int)
    m = flows.merge(log_df, on=["capture_file", "client_port"], how="outer",
                    indicator=True, suffixes=("", "_log"))
    report = []
    ok_all = True
    for gname, gl in log_df.groupby("group", sort=False):
        cf = gl["capture_file"].iloc[0]
        in_pcap = flows[flows["capture_file"] == cf]
        mg = m[m["capture_file"] == cf]
        matched = int((mg["_merge"] == "both").sum())
        missing = int((mg["_merge"] == "right_only").sum())
        extra = int((mg["_merge"] == "left_only").sum())
        both = mg[mg["_merge"] == "both"]
        consist = int((both["handshake_complete"].astype(bool) == both["connected"].astype(str).str.lower().eq("true")).sum())
        ok = (matched == len(gl) and missing == 0)
        ok_all &= ok
        report.append(dict(group=gname, capture_file=cf, trials_in_log=len(gl),
                           flows_in_capture=len(in_pcap), matched=matched,
                           missing_in_capture=missing, extra_flows_not_in_log=extra,
                           log_vs_packet_consistent=consist, ok=ok))
    matched_df = m[m["_merge"] == "both"].drop(columns=["_merge"]).copy()
    matched_df["label"] = (matched_df["condition"] != "normal").astype(int)  # 1=장애, 0=정상
    matched_df = matched_df.sort_values("exp_order").reset_index(drop=True)
    return matched_df, pd.DataFrame(report), ok_all
