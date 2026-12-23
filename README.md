# SecureFlow

DevSecOps 기반 보안 점검·취약점 관리 로컬 MVP. 코드와 의존성 검사 결과를 정규화하고, 조치 이력 및 재검증을 관리한다.

## 아키텍처

```text
Local Git checkout -> Semgrep / OSV-Scanner -> JSON envelope
       -> FastAPI + SQLite (PostgreSQL optional) -> React dashboard
       -> Compare / triage / policy evaluation
```

## 실행 방법

Python 3.12 및 Node 22+가 필요하다. 먼저 의존성을 설치한다.

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
pip install -r requirements-scanners.txt
(cd frontend && npm ci)
```

터미널 1 (API):

```sh
PYTHONPATH=backend python -m uvicorn secureflow.app:app --host 127.0.0.1 --port 8000
```

터미널 2 (UI):

```sh
cd frontend && npm run dev
```

브라우저에서 http://127.0.0.1:5173/ 를 연다. 기본 데이터베이스는 data/secureflow.sqlite.

## 보안 검사

Semgrep과 공식 OSV-Scanner v2.8.1을 설치해 PATH에 배치한다. 깨끗한 로컬 Git 사본만 사용한다.

```sh
python scanners/scan.py --target /path/to/aetheria --project Aetheria --output reports/baseline
PYTHONPATH=backend python -m secureflow.cli reports/baseline/semgrep.json
PYTHONPATH=backend python -m secureflow.cli reports/baseline/osv.json
```

다른 npm 프로젝트의 lockfile이 루트에 없으면 `--lockfile frontend/package-lock.json` 옵션을 이용한다.
기준선과 수정된 커밋을 같은 설정으로 검사한 뒤 UI에서 비교하거나 `python scanners/gate.py reports/base/semgrep.json reports/candidate/semgrep.json` 으로 로컬 정책을 검사한다. 새로운 HIGH/CRITICAL 또는 실패·미분류는 정상 통과가 아니다. 조치 상태는 보고서 검토 후 결정한다.

## 테스트
```sh
PYTHONPATH=backend python -m unittest discover -s backend/tests -v
(cd frontend && npm run build)
```

## 개발 기록
- [01. 요구사항과 환경 설계](docs/01-design.md)
- [02. 실제 검사기 구축 및 기준선](docs/02-scanner.md)
- [03. 정규화·취약점 관리 API](docs/03-api.md)
- [04. React 대시보드](docs/04-dashboard.md)
- [05. 검증 결과 및 한계](docs/05-validation.md)
- [06. PostgreSQL 실환경 검증](docs/06-postgresql.md)
- [07. 에테리아 수정 사본 검증 및 원본 반영](docs/07-aetheria-remediation.md)
- [08. GitHub 검사 보고서 자동 수집](docs/08-github-artifacts.md)
- [09. 에테리아 Windows 로컬 보안 검증](docs/09-aetheria-local-security-validation.md)

## 상태
로컬 SQLite 테스트, 실제 Aetheria 검사, [GitHub Actions 원격 빌드·보안 검사](https://github.com/kiana-42324/SecureFlow/actions) 성공 확인. PostgreSQL 17.12 연결 및 테스트 6개 통과. GitHub Actions 최소화 artifact와 REST API 자동 수집 CLI 구현. Docker Compose 자체 기동, 사용자 토큰 기반 지속 실행, 실제 PR 차단 정책, UI 시각 검증은 추가 검증 대상이다. 검증 패치를 원본 Aetheria main에 반영하고 원격 main 재검증을 완료했다. 운영 배포는 별도 수행하지 않았다. 상세 보안 결과와 민감한 데이터는 Git에 넣지 않는다.
