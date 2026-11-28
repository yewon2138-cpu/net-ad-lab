"""캡처 파일 → 추출 → 특징 → 학습/평가 → 트러블슈팅 → 그래프 → 결과 저장
(나중에 대시보드에서도 analyze_run() 하나만 호출하면 같은 결과를 얻도록 구성)"""
import json
import os
import platform
import shutil
import sys
from datetime import datetime

import numpy as np
import pandas as pd

from . import config as C
from .features import load_packets, aggregate_flows, match_with_log, MISSING_VALUE_RULES
from .detector import train_and_score
from .evaluate import evaluate
from .troubleshoot import troubleshoot
from . import visualize

ID_COLS = ["exp_order", "group", "condition", "role", "label", "trial_in_group",
           "capture_file", "client_port", "server_port", "tcp_streams", "ip_pair"]
REF_COLS = ["client_syn_count", "synack_count", "rst_count", "fin_count", "retrans_count",
            "client_payload", "server_payload", "server_response_time", "mean_ack_rtt",
            "handshake_complete", "server_delay_s", "connected", "client_elapsed_s"]


def _dirs(run_dir):
    d = {k: os.path.join(run_dir, k) for k in ["captures", "data", "results", "reports", "figures"]}
    for p in d.values():
        os.makedirs(p, exist_ok=True)
    return d


def write_versions(run_dir, extra=None):
    _dirs(run_dir)
    import sklearn, matplotlib
    info = dict(
        created=datetime.now().isoformat(timespec="seconds"),
        python=sys.version, platform=platform.platform(),
        pandas=pd.__version__, numpy=np.__version__,
        scikit_learn=sklearn.__version__, matplotlib=matplotlib.__version__,
        program="netad (비지도학습 기반 네트워크 패킷 이상 탐지) v1.0",
    )
    info.update(extra or {})
    cfg = {k: getattr(C, k) for k in dir(C) if k.isupper()}
    with open(os.path.join(run_dir, "reports", "environment_and_versions.json"), "w", encoding="utf-8") as f:
        json.dump(info, f, ensure_ascii=False, indent=2)
    with open(os.path.join(run_dir, "reports", "experiment_config.json"), "w", encoding="utf-8") as f:
        json.dump(dict(settings=cfg, rationale=C.RATIONALE, missing_value_rules=MISSING_VALUE_RULES),
                  f, ensure_ascii=False, indent=2, default=str)
    src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dst = os.path.join(run_dir, "source_code_snapshot")
    if not os.path.exists(dst):
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("results", "__pycache__", "*.zip", ".git"))


def analyze_run(run_dir, extractor, log=print):
    d = _dirs(run_dir)
    exp_log = pd.read_csv(os.path.join(d["data"], "experiment_log.csv"), encoding="utf-8-sig")

    # 1) 패킷 추출
    pk_list = []
    for cf in exp_log["capture_file"].unique():
        pcap = os.path.join(d["captures"], cf)
        out = os.path.join(d["data"], f"packets_{os.path.splitext(cf)[0]}.csv")
        extractor(pcap, out)
        pk = load_packets(out, cf)
        log(f"  패킷 추출: {cf} → {len(pk)}개 패킷")
        pk_list.append(pk)
    packets = pd.concat(pk_list, ignore_index=True)
    packets.to_csv(os.path.join(d["data"], "packets_all.csv"), index=False, encoding="utf-8-sig")

    # 2) 흐름 집계 + 3) 로그 매칭 검증
    flows = aggregate_flows(packets)
    flows.to_csv(os.path.join(d["data"], "flow_features_all.csv"), index=False, encoding="utf-8-sig")
    labeled, vrep, ok = match_with_log(flows, exp_log)
    vrep.to_csv(os.path.join(d["reports"], "validation_trials_vs_flows.csv"), index=False, encoding="utf-8-sig")
    log("\n[검증] 실험 횟수 vs 캡처된 TCP 흐름 수")
    log(vrep.to_string(index=False))
    if not ok:
        log("  [경고] 일부 실험이 캡처에서 발견되지 않았습니다. 매칭된 흐름만 분석합니다.")

    cols = ID_COLS + C.MODEL_FEATURES + REF_COLS
    labeled = labeled[[c for c in cols if c in labeled.columns]]
    labeled.to_csv(os.path.join(d["data"], "flow_features_labeled.csv"), index=False, encoding="utf-8-sig")
    train = labeled[labeled.role == "train"].reset_index(drop=True)
    ev = labeled[labeled.role == "eval"].reset_index(drop=True)
    train.to_csv(os.path.join(d["data"], "train_data.csv"), index=False, encoding="utf-8-sig")
    ev.to_csv(os.path.join(d["data"], "eval_data.csv"), index=False, encoding="utf-8-sig")
    log(f"\n학습 데이터 {len(train)}개 / 평가 데이터 {len(ev)}개 (모델 특징 {len(C.MODEL_FEATURES)}개)")
    log("  모델 특징: " + ", ".join(C.MODEL_FEATURES))

    # 4) Isolation Forest
    model, tr_res, ev_res = train_and_score(train, ev)
    allres = pd.concat([tr_res, ev_res]).sort_values("exp_order")
    allres.to_csv(os.path.join(d["results"], "anomaly_detection_results.csv"), index=False, encoding="utf-8-sig")

    # 5) 평가
    summary, cm, stats, score_stats, fp_df, fn_df = evaluate(ev_res, tr_res, model.supplementary_threshold_)
    summary["validation_all_trials_matched"] = bool(ok)
    summary["model_params"] = C.IFOREST_PARAMS
    summary["model_features"] = C.MODEL_FEATURES
    stats.to_csv(os.path.join(d["results"], "group_feature_statistics.csv"), encoding="utf-8-sig")
    score_stats.to_csv(os.path.join(d["results"], "group_anomaly_score_statistics.csv"), encoding="utf-8-sig")
    fp_df.to_csv(os.path.join(d["results"], "false_positives.csv"), index=False, encoding="utf-8-sig")
    fn_df.to_csv(os.path.join(d["results"], "false_negatives.csv"), index=False, encoding="utf-8-sig")
    with open(os.path.join(d["reports"], "performance_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    # 6) 트러블슈팅
    tdf, bdf = troubleshoot(tr_res, ev_res)
    tdf.to_csv(os.path.join(d["results"], "troubleshooting_report.csv"), index=False, encoding="utf-8-sig")
    bdf.to_csv(os.path.join(d["results"], "normal_baseline_from_training.csv"), encoding="utf-8-sig")

    # 7) 그래프
    figs, font = visualize.make_all(allres, cm, summary, d["figures"])

    txt = _summary_text(summary, vrep, score_stats, tdf, font)
    with open(os.path.join(d["reports"], "performance_summary.txt"), "w", encoding="utf-8") as f:
        f.write(txt)
    log("\n" + txt)
    return summary


def _summary_text(s, vrep, score_stats, tdf, font):
    cm = s["confusion_matrix"]
    L = ["=" * 60, " 성능 평가 요약", "=" * 60,
         f"학습 데이터(정상) {s['n_train']}개로만 학습, 평가 데이터 {s['n_eval']}개로 검증",
         f"모델: IsolationForest {s['model_params']}",
         f"양성(장애)={s['positive_class']}, 음성={s['negative_class']}", "",
         f"정확도(Accuracy) : {s['accuracy']:.4f}",
         f"정밀도(Precision): {s['precision']:.4f}",
         f"재현율(Recall)   : {s['recall']:.4f}",
         f"F1-score         : {s['f1']:.4f}",
         f"오탐률(FPR)      : {s['fpr']:.4f}" if s["fpr"] is not None else "오탐률: 계산 불가", "",
         f"혼동행렬: TN={cm['TN']} FP={cm['FP']} FN={cm['FN']} TP={cm['TP']}", "",
         "장애 유형별 탐지율:"]
    for g, v in s["detection_rate_by_fault"].items():
        L.append(f"  {g}: {v*100:.1f}%")
    L += ["", f"참고) 학습 데이터 자체의 이상 판정 비율: {s['train_self_anomaly_rate']*100:.1f}% "
          "(contamination='auto' 기준점 때문에 학습 데이터 일부도 이상으로 판정될 수 있음)", "",
          "집단별 평균 decision_function 점수 (낮을수록 이상):"]
    for g, r in score_stats.iterrows():
        L.append(f"  {g}: 평균 {r['mean']:+.4f} (표준편차 {r['std']:.4f}, n={int(r['count'])})")
    sp = s["supplementary"]
    L += ["", "-" * 60, " [보조 결과] " + sp["description"],
          f"  임계값={sp['threshold']:+.4f} | 정확도 {sp['accuracy']:.4f} 정밀도 {sp['precision']:.4f} "
          f"재현율 {sp['recall']:.4f} F1 {sp['f1']:.4f} 오탐률 {sp['fpr']:.4f}",
          f"  혼동행렬 TN={sp['TN']} FP={sp['FP']} FN={sp['FN']} TP={sp['TP']}",
          "  ※ 보고서의 주 결과는 위의 contamination='auto' 결과이며, 이것은 참고용 비교입니다.", "-" * 60]
    L += ["", f"실험 횟수-흐름 수 검증 통과: {s['validation_all_trials_matched']}"]
    if len(tdf):
        L += ["", "규칙 기반 원인 후보 집계 (이상 판정된 흐름만):"]
        for k, v in tdf["cause_candidates"].value_counts().items():
            L.append(f"  [{v}건] {k}")
    L += ["", f"그래프 폰트: {font}", "=" * 60]
    return "\n".join(L)
