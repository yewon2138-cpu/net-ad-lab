"""Isolation Forest 이상 탐지 (정상 학습 데이터만으로 학습)"""
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from . import config as C


def train_and_score(train_df, eval_df, features=C.MODEL_FEATURES):
    X_train = train_df[features].astype(float)
    X_eval = eval_df[features].astype(float)
    if X_train.isna().any().any() or X_eval.isna().any().any():
        raise ValueError("모델 입력 특징에 결측값이 있습니다. features.py 처리 규칙을 확인하세요.")
    model = IsolationForest(**C.IFOREST_PARAMS)
    model.fit(X_train)                       # 정답 라벨 사용 안 함 (비지도)
    # 보조 임계값: 학습(정상) 데이터 점수만으로 결정 (평가 데이터 미사용)
    train_dec = model.decision_function(X_train)
    supp_thr = float(np.percentile(train_dec, C.SUPPLEMENTARY_TRAIN_PERCENTILE))
    model.supplementary_threshold_ = supp_thr
    out = []
    for df, X in [(train_df, X_train), (eval_df, X_eval)]:
        r = df.copy()
        r["if_predict"] = model.predict(X)              # 1=정상, -1=이상
        r["if_decision"] = model.decision_function(X)   # 0 미만이면 이상 (낮을수록 더 이상)
        r["if_score_samples"] = model.score_samples(X)
        r["pred_anomaly"] = (r["if_predict"] == -1).astype(int)          # 주 결과
        r["pred_anomaly_supp"] = (r["if_decision"] < supp_thr).astype(int)  # 보조 결과
        out.append(r)
    return model, out[0], out[1]
