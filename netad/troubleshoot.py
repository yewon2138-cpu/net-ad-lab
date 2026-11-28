"""트러블슈팅 지원 (규칙 기반, 정답 라벨 미사용)

중요: Isolation Forest 는 '정상과 다르다(이상)'만 알려줄 뿐 원인을 분류하지 않는다.
원인 후보는 이 파일의 규칙이 '패킷에서 관찰된 특징'과 '정상 학습 데이터 범위'를
비교해서 따로 제시한다. group/condition/label/server_delay_s 등 정답 정보는 읽지 않는다.
"""
import numpy as np
import pandas as pd

from . import config as C

COMPARE_COLS = C.MODEL_FEATURES + ["server_response_time", "mean_ack_rtt"]
FORBIDDEN = {"group", "condition", "label", "server_delay_s", "role", "connected", "error"}


def baseline(train_df):
    b = {}
    for c in COMPARE_COLS:
        v = train_df[c].astype(float).dropna()
        med = float(v.median()) if len(v) else np.nan
        mad = float((v - med).abs().median()) if len(v) else np.nan
        b[c] = dict(median=med, p01=float(v.quantile(0.01)) if len(v) else np.nan,
                    p99=float(v.quantile(0.99)) if len(v) else np.nan,
                    max=float(v.max()) if len(v) else np.nan, mad=mad)
    return b


def _robust_z(x, s):
    if x != x or s["median"] != s["median"]:
        return np.nan
    scale = 1.4826 * s["mad"]
    if scale == 0 or scale != scale:
        spread = max(abs(s["max"] - s["median"]), 1e-9)
        return (x - s["median"]) / spread
    return (x - s["median"]) / scale


def diagnose_row(r, b):
    """관찰 특징만으로 원인 후보와 근거를 만든다."""
    hs = r["synack_count"] > 0
    srt = r["server_response_time"]
    srt_p99 = b["server_response_time"]["p99"]
    retr_max = b["retrans_ratio"]["max"]
    cause, evidence = [], []

    if not hs and r["rst_count"] > 0:
        cause.append("연결 거부: 대상 포트에 서비스가 실행되지 않았거나 접속이 거부됨")
        evidence.append(f"SYN-ACK 0개, RST {int(r['rst_count'])}개, 페이로드 {int(r['total_payload'])}B")
        if r["client_syn_count"] > 1:
            evidence.append(f"클라이언트 SYN {int(r['client_syn_count'])}회 재시도(OS 재시도 동작)")
    elif not hs and r["rst_count"] == 0:
        cause.append("연결 응답 없음: 방화벽 차단/호스트 무응답 의심 (SYN 에 응답 없음)")
        evidence.append(f"SYN {int(r['client_syn_count'])}회, SYN-ACK·RST 없음")
    else:
        if srt == srt and srt_p99 == srt_p99 and srt > srt_p99 * 3 and r["retrans_ratio"] <= retr_max:
            cause.append("서비스(애플리케이션) 응답 지연: 연결과 전송은 정상인데 서버가 늦게 응답")
            evidence.append(f"요청→응답 대기 {srt*1000:.1f}ms (정상 99% 상한 {srt_p99*1000:.1f}ms)")
            evidence.append(f"재전송 비율 {r['retrans_ratio']:.3f} ≤ 정상 최대 {retr_max:.3f} → 패킷 손실 근거 없음")
        if r["retrans_ratio"] > retr_max:
            cause.append("패킷 손실/네트워크 품질 문제 의심 (재전송 증가)")
            evidence.append(f"재전송 비율 {r['retrans_ratio']:.3f} > 정상 최대 {retr_max:.3f}")
        if r["server_payload"] < C.RESPONSE_SIZE and r["client_payload"] >= C.REQUEST_SIZE:
            cause.append("응답 불완전: 서버 응답 데이터가 기대보다 적음")
            evidence.append(f"서버 페이로드 {int(r['server_payload'])}B")
    if not cause:
        cause.append("규칙에 해당 없음: 정상 범위와 다른 특징이 있어 수동 확인 필요")
    return cause, evidence


def troubleshoot(train_res, eval_res):
    b = baseline(train_res)
    rows = []
    for _, r in eval_res[eval_res["pred_anomaly"] == 1].iterrows():
        zs = {c: _robust_z(float(r[c]), b[c]) for c in COMPARE_COLS}
        top = sorted([(c, z) for c, z in zs.items() if z == z], key=lambda x: -abs(x[1]))[:3]
        obs = r.drop(labels=[c for c in FORBIDDEN if c in r.index])  # 정답 정보 제거 후 진단
        cause, ev = diagnose_row(obs, b)
        if cause[0].startswith("규칙에 해당 없음") and top and abs(top[0][1]) < 3:
            cause = ["특징이 정상 학습 범위 안(|z|<3): 실제 장애보다 모델 오탐 가능성이 큼"]
            ev = [f"가장 많이 벗어난 특징도 z={top[0][1]:+.1f} 수준"]
        rows.append(dict(
            exp_order=r["exp_order"], capture_file=r["capture_file"], client_port=r["client_port"],
            tcp_streams=r["tcp_streams"], if_decision=r["if_decision"],
            cause_candidates=" | ".join(cause), evidence=" | ".join(ev),
            top_deviating_features=", ".join(f"{c}(z={z:+.1f}, 값={r[c]:.4g}, 정상중앙값={b[c]['median']:.4g})" for c, z in top),
            # 아래 열은 '사후 확인용'으로만 붙임 (원인 추정 과정에서는 사용하지 않음)
            actual_group_for_checking=r["group"],
        ))
    tdf = pd.DataFrame(rows)
    bdf = pd.DataFrame(b).T
    return tdf, bdf
