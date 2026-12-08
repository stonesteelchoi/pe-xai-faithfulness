# 환경 검증 기록

`scripts/verify_env.sh` 실행 결과를 보존하는 디렉터리다. `runs/` 는 `.gitignore` 대상이라
검증 근거가 저장소에 남지 않으므로, 논문에 인용할 실행 결과는 이곳에 복사해 커밋한다.

| 파일 | 환경 | 결과 |
|---|---|---|
|  `verification-20260903-local-py312.json` | Python 3.12.3 / torch 2.8.0 / CPU (컨테이너 밖 네이티브) | ruff 통과, pytest 107건 통과, 합성 스모크 통과 |
|  `verification-20261208-windows-rtx5070-py312.json` | Python 3.12.10 / torch 2.8.0+cu128 / Windows 11 네이티브, CUDA 사용 가능(RTX 5070 Laptop) | ruff 통과, pytest 512건 통과, 합성 스모크 통과, 논문 수치 감사 285건 통과, 근거구간 스모크 통과 |

Windows 기록은 `main` 의 `00712df` 를 `scripts/setup.ps1 -TorchIndex cu128` 과 `pip install -e ".[xai]"` 로 설치한 뒤,
Git Bash에서 `.venv/Scripts` 를 `PATH` 앞에 두고 `PYTHON=.venv/Scripts/python.exe bash scripts/verify_env.sh` 로 만들었다.
`verify_env.sh` 가 `ruff` 를 `PATH` 에서 찾기 때문이다. 이 기록은 합성 데이터 기반 검증이며 PSA 데이터셋을 쓰는 실행은 포함하지 않는다.

## 아직 채워지지 않은 칸

Docker 이미지 빌드 자체는 아직 실행되지 않았다(작성 환경에서 컨테이너 레지스트리가 차단됨).
네트워크가 되는 장비에서 아래를 실행한 뒤 산출된 `verification.json` 을 이 디렉터리에 추가하면
검증이 완결된다.

```bash
docker compose -f docker/docker-compose.yml build
docker compose -f docker/docker-compose.yml run --rm verify
cp runs/verification/<타임스탬프>/verification.json docs/verification/verification-<날짜>-docker.json
```
