"""웹앱 분석 엔진: 기존 netad 코드(수정하지 않은 사본)를 그대로 호출한다."""
import io
import json
import os

import numpy as np
import pandas as pd

from netad import config as C
from netad.detector import train_and_score
from netad.evaluate import evaluate, basic_metrics
from netad.troubleshoot import baseline, diagnose_row, _robust_z, COMPARE_COLS, FORBIDDEN

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")
ORIG = os.path.join(DATA, "original")
FEATURES = list(C.MODEL_FEATURES)
GROUP_ORDER = ["TRAIN", "A_normal", "B_fail", "C_delay"]
GROUP_KO = {"TRAIN": "학습(정상)", "A_normal": "A 정상", "B_fail": "B 연결 실패", "C_delay": "C 응답 지연"}

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_UPLOAD_ROWS = 5000
RATIO_COLS = ["syn_ratio", "ack_ratio", "rst_ratio", "fin_ratio", "retrans_ratio", "payload_pkt_ratio"]
RULE_COLS = ["synack_count", "rst_count", "client_syn_count", "server_response_time",
             "client_payload", "server_payload"]


# ── 데이터 불러오기 ──────────────────────────────────────────
def data_status():
    need = ["flows_public.csv", "packets_public.csv", "metadata.json"]
    missing = [f for f in need if not os.path.exists(os.path.join(DATA, f))]
    return len(missing) == 0, missing


def load_flows():
    return pd.read_csv(os.path.join(DATA, "flows_public.csv"))


def load_packets():
    return pd.read_csv(os.path.join(DATA, "packets_public.csv"))


def load_meta():
    with open(os.path.join(DATA, "metadata.json"), encoding="utf-8") as f:
        return json.load(f)


def load_original():
    """Windows 본 실험에서 계산된 원래 결과 (웹앱이 다시 계산하지 않은 값)"""
    o = {}
    p = os.path.join(ORIG, "original_summary.json")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            o["summary"] = json.load(f)
    for k, fn in [("results", "original_results.csv"), ("troubleshooting", "original_troubleshooting.csv"),
                  ("validation", "original_validation.csv")]:
        p = os.path.join(ORIG, fn)
        if os.path.exists(p):
            o[k] = pd.read_csv(p)
    p = os.path.join(ORIG, "experiment_config.json")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            o["config"] = json.load(f)
    fd = os.path.join(ORIG, "figures")
    o["figures"] = sorted(os.path.join(fd, f) for f in os.listdir(fd)) if os.path.isdir(fd) else []
    return o


# ── 웹앱 재계산 ───────────────────────────────────────────────
def recompute(flows):
    """정상 학습 데이터로만 학습 → 평가 데이터 판정. 설정은 원래 실험과 동일."""
    train = flows[flows.role == "train"].reset_index(drop=True)
    ev = flows[flows.role == "eval"].reset_index(drop=True)
    model, tr, er = train_and_score(train, ev)
    summary, cm, stats, score_stats, fp_df, fn_df = evaluate(er, tr, model.supplementary_threshold_)
    cm_supp = np.array([[summary["supplementary"]["TN"], summary["supplementary"]["FP"]],
                        [summary["supplementary"]["FN"], summary["supplementary"]["TP"]]])
    return dict(model=model, train=tr, eval=er, summary=summary, cm=cm, cm_supp=cm_supp,
                stats=stats, score_stats=score_stats, fp=fp_df, fn=fn_df,
                threshold_auto=0.0, threshold_supp=float(model.supplementary_threshold_),
                base=baseline(tr))


# ── 트러블슈팅 (기존 규칙 함수 재사용) ────────────────────────
def troubleshoot_rows(df, base):
    """df: 이상 판정된 흐름들. 정답 관련 열은 제거한 뒤 기존 diagnose_row 규칙 적용."""
    rows = []
    for _, r in df.iterrows():
        zs = {}
        for c in COMPARE_COLS:
            if c in r.index and pd.notna(r[c]):
                zs[c] = _robust_z(float(r[c]), base[c])
        top = sorted([(c, z) for c, z in zs.items() if z == z], key=lambda x: -abs(x[1]))[:3]
        rules_ok = all(c in r.index for c in RULE_COLS)
        if rules_ok:
            obs = r.drop(labels=[c for c in FORBIDDEN if c in r.index])
            cause, ev = diagnose_row(obs, base)
            if cause[0].startswith("규칙에 해당 없음") and top and abs(top[0][1]) < 3:
                cause = ["특징이 정상 학습 범위 안(|z|<3): 실제 장애보다 모델 오탐 가능성이 큼"]
                ev = [f"가장 많이 벗어난 특징도 z={top[0][1]:+.1f} 수준"]
        else:
            cause = ["규칙 분석 불가: 규칙에 필요한 참고 열(SYN-ACK 수, RST 수, 응답 대기시간 등)이 없음"]
            ev = []
        rows.append(dict(
            flow_id=r.get("flow_id", r.name), if_decision=r["if_decision"],
            cause_candidates=" | ".join(cause), evidence=" | ".join(ev),
            top_deviating_features=", ".join(f"{c}(z={z:+.1f})" for c, z in top),
            zscores=zs,
        ))
    return pd.DataFrame(rows)


# ── 업로드 CSV 검증 ───────────────────────────────────────────
def validate_upload(raw_bytes):
    """반환: (DataFrame 또는 None, 오류 목록, 경고 목록)"""
    errors, warns = [], []
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        return None, [f"파일이 너무 큽니다 ({len(raw_bytes)/1e6:.1f}MB > 5MB)."], warns
    df = None
    for enc in ["utf-8-sig", "cp949"]:
        try:
            df = pd.read_csv(io.BytesIO(raw_bytes), encoding=enc)
            break
        except UnicodeDecodeError:
            continue
        except Exception as e:  # noqa: BLE001
            return None, [f"CSV 를 읽을 수 없습니다: {type(e).__name__}: {e}"], warns
    if df is None:
        return None, ["인코딩을 인식할 수 없습니다 (UTF-8 또는 CP949 로 저장하세요)."], warns
    if df.empty:
        return None, ["데이터 행이 없습니다."], warns
    if len(df) > MAX_UPLOAD_ROWS:
        return None, [f"행이 너무 많습니다 ({len(df)} > {MAX_UPLOAD_ROWS})."], warns
    df.columns = [str(c).strip() for c in df.columns]
    miss = [c for c in FEATURES if c not in df.columns]
    if miss:
        return None, ["필수 특징 열이 없습니다: " + ", ".join(miss)], warns
    for c in FEATURES:
        df[c] = pd.to_numeric(df[c], errors="coerce")
    bad = df[FEATURES].isna()
    if bad.any().any():
        cols = bad.any()[bad.any()].index.tolist()
        rows = (bad.any(axis=1)[bad.any(axis=1)].index + 2).tolist()[:10]
        errors.append(f"숫자가 아니거나 빈 값이 있습니다. 열: {', '.join(cols)} / CSV 행 번호(예): {rows}")
    if not np.isfinite(df[FEATURES].to_numpy(dtype=float, na_value=0)).all():
        errors.append("무한대(inf) 값이 있습니다.")
    neg = [c for c in FEATURES if (df[c] < 0).any()]
    if neg:
        errors.append("음수가 될 수 없는 열에 음수가 있습니다: " + ", ".join(neg))
    over = [c for c in RATIO_COLS if (df[c] > 1).any()]
    if over:
        errors.append("비율 열은 0~1 이어야 합니다: " + ", ".join(over))
    if (df["pkt_count"] < 1).any():
        errors.append("pkt_count 는 1 이상이어야 합니다.")
    if errors:
        return None, errors, warns
    if (df["pkt_count"] != df["pkt_count"].round()).any():
        warns.append("pkt_count 에 정수가 아닌 값이 있습니다.")
    dropped = [c for c in df.columns if c.lower() in {"ip", "ip.src", "ip.dst", "src_ip", "dst_ip", "client_port",
                                                       "server_port", "tcp.srcport", "tcp.dstport", "ip_pair"}]
    if dropped:
        df = df.drop(columns=dropped)
        warns.append("식별 정보 열을 분석 전에 제거했습니다: " + ", ".join(dropped))
    if not all(c in df.columns for c in RULE_COLS):
        warns.append("규칙 기반 원인 분석용 참고 열이 없어 이상 점수만 계산합니다 (원인 후보 분석은 생략).")
    for c in RULE_COLS:
        if c in df.columns:
            df[c] = pd.to_numeric(df[c], errors="coerce")
    if "flow_id" not in df.columns:
        df.insert(0, "flow_id", [f"U{i+1:04d}" for i in range(len(df))])
    return df.reset_index(drop=True), errors, warns


def score_new(model, df, thr_supp):
    X = df[FEATURES].astype(float)
    r = df.copy()
    r["if_decision"] = model.decision_function(X)
    r["if_score_samples"] = model.score_samples(X)
    r["판정_기본"] = np.where(model.predict(X) == -1, "이상", "정상")
    r["판정_보조"] = np.where(r["if_decision"] < thr_supp, "이상", "정상")
    r["pred_anomaly"] = (r["판정_기본"] == "이상").astype(int)
    return r


def template_csv(flows):
    cols = ["flow_id"] + FEATURES + RULE_COLS
    t = flows[flows.role == "eval"].groupby("group").head(2)[cols].copy()
    t["flow_id"] = [f"EX{i+1:02d}" for i in range(len(t))]
    return t.to_csv(index=False).encode("utf-8-sig")
