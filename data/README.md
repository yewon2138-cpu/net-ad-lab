# data 폴더

이 폴더에는 `tools/export_public_data.py` 가 만든 **공개용 비식별 데이터**만 넣습니다.

```bat
python tools\export_public_data.py "C:\netad_project\results\run_full_날짜_시각"
```

생성되는 파일: flows_public.csv, packets_public.csv, metadata.json, original/ (원래 실험 결과)

넣으면 안 되는 것: PCAPNG/PCAP 원본, 개인 통신 캡처, 실제 IP·포트가 담긴 CSV
