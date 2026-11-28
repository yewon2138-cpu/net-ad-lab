"""성능 평가: 정확도, 정밀도, 재현율, F1, 오탐률, 유형별 탐지율, 혼동행렬, 집단별 통계"""
import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)

from . import config as C

STAT_COLS = C.MODEL_FEATURES + ["server_response_time", "mean_ack_rtt"]


def basic_metrics(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return dict(accuracy=float(accuracy_score(y, p)),
                precision=float(precision_score(y, p, zero_division=0)),
                recall=float(recall_score(y, p, zero_division=0)),
                f1=float(f1_score(y, p, zero_division=0)),
                fpr=float(fp / (fp + tn)) if (fp + tn) else None,
                TN=int(tn), FP=int(fp), FN=int(fn), TP=int(tp))


def evaluate(eval_res, train_res, supp_threshold=None):
    y = eval_res["label"].astype(int)
    p = eval_res["pred_anomaly"].astype(int)
    cm = confusion_matrix(y, p, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    per_group = {}
    for g, d in eval_res.groupby("group", sort=False):
        per_group[g] = dict(
            n=int(len(d)), predicted_anomaly=int(d["pred_anomaly"].sum()),
            anomaly_rate=float(d["pred_anomaly"].mean()),
            mean_decision=float(d["if_decision"].mean()),
            std_decision=float(d["if_decision"].std(ddof=0)),
            anomaly_rate_supplementary=float(d["pred_anomaly_supp"].mean()),
        )
    summary = dict(
        n_train=int(len(train_res)), n_eval=int(len(eval_res)),
        accuracy=float(accuracy_score(y, p)),
        precision=float(precision_score(y, p, zero_division=0)),
        recall=float(recall_score(y, p, zero_division=0)),
        f1=float(f1_score(y, p, zero_division=0)),
        fpr=float(fp / (fp + tn)) if (fp + tn) else None,
        confusion_matrix=dict(TN=int(tn), FP=int(fp), FN=int(fn), TP=int(tp),
                              note="행=실제(0 정상,1 장애), 열=예측(0 정상,1 이상)"),
        detection_rate_by_fault={g: v["anomaly_rate"] for g, v in per_group.items()
                                 if not g.startswith("A_")},
        per_group=per_group,
        train_self_anomaly_rate=float(train_res["pred_anomaly"].mean()),
        train_mean_decision=float(train_res["if_decision"].mean()),
        supplementary=dict(
            description=f"보조 결과: 학습 데이터 decision 점수 하위 {C.SUPPLEMENTARY_TRAIN_PERCENTILE}% 를 임계값으로 사용 (평가 데이터 미사용)",
            threshold=supp_threshold,
            train_self_anomaly_rate=float(train_res["pred_anomaly_supp"].mean()),
            **basic_metrics(y, eval_res["pred_anomaly_supp"].astype(int))),
        positive_class="B_fail + C_delay (장애=1)", negative_class="A_normal (정상=0)",
    )
    allres = pd.concat([train_res, eval_res])
    stats = allres.groupby("group", sort=False)[STAT_COLS].agg(["mean", "std", "min", "max"])
    score_stats = allres.groupby("group", sort=False)["if_decision"].agg(["count", "mean", "std", "min", "max"])
    fp_df = eval_res[(eval_res["label"] == 0) & (eval_res["pred_anomaly"] == 1)]
    fn_df = eval_res[(eval_res["label"] == 1) & (eval_res["pred_anomaly"] == 0)]
    return summary, cm, stats, score_stats, fp_df, fn_df
