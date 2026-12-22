# 05. 실행 검증 (2026-12-22)

## 검증 결과
- Python unittest: 6/6 통과. 검사 실패, 재검증, 예외/오탐 처리, 정책 결과, 중복과 버전 변경, 출처 제한 등.
- React/Vite: npm install 68개 패키지, 프로덕션 빌드 성공.
- FastAPI 및 Vite 개발 서버를 같은 실행에서 구동해 프론트엔드 프록시 경유 `/api/health` HTTP 성공, HTML 반환 확인. 초기 별도 프로세스 실행에서는 클라우드 실행 격리로 포트 접속이 거부되었으나 동일 실행에서 통합 확인 완료. 실제 브라우저 인터랙션·시각 QA는 아직 수행하지 않았다.
- Aetheria 재실행 검사: 동일 커밋에서 SAST 0건(1.864초), SCA 3건(1.891초); 성공 보고서 2개를 API로 저장, 프로젝트 1개·검사 2개·정규화 후보 3개 확인.
- 의존성 검사기의 명시 심각도: CRITICAL 후보 1건, MEDIUM 후보 2건. 실제 런타임 영향·도달성·정오탐은 아직 판명되지 않았으며 Aetheria 수정·운영 배포는 하지 않았다.
- PostgreSQL Compose 직접 실행은 Docker 미설치로 미검증. GitHub Actions 원격 실행·PR 보호 규칙 및 GitHub API 결과 자동 수집은 미검증/후속 작업. 로컬 CLI 정책 판정 제공; 원격 필수 검사 설정은 사용자가 실제 적용할 저장소 정책 결정 시 진행한다.

## 보안
raw report, demo SQLite DB, 토큰/비밀번호 및 소스 스니펫은 저장소에서 제외한다. 단일 사용자 로컬 서비스 전제. 합성 fixture와 실제 검사 결과 구분. Semgrep 3개 규칙의 제한된 범위를 명시하고, '0건'을 무취약으로 해석하지 않는다.

## CI 보안 검사 추가
`.github/workflows/security.yml`을 추가하여 이 저장소 자체의 SAST/SCA 검사를 push·PR 시 실행하고, PR에서는 base commit의 별도 worktree 검사와 비교하도록 구성했다. OSV 바이너리는 로컬에서 받은 고정 버전의 SHA-256으로 고정했으며 GitHub Actions는 commit SHA를 사용한다. 최소 읽기 권한, 자격증명 보존 해제, raw 보고서 미업로드를 적용했다. GitHub에서 실제 branch protection을 켜지 않았으므로 검사 결과를 병합 필수로 강제하지는 않는다. 외부 프로젝트에는 workflow를 설치하지 않았다. 원격 실행 결과는 별도로 확인한다.

추가로 SecureFlow 자체의 최종 보안 파이프라인을 같은 로컬 도구로 실행한 결과 Semgrep 성공, 제한 규칙 0건(2.602초), OSV-Scanner 성공, 0건(1.816초)이었다. 이 수치는 해당 체크아웃과 당시의 도구·규칙·데이터베이스 기준이며 보안 보장이 아니다.

## GitHub Actions 원격 검증
2026-12-22, 원격 커밋 `e11bea8ac5c241e27df85db810ee6621b8f8b4a7`의 두 워크플로가 GitHub Actions에서 모두 성공했다.
- [SecureFlow validation #4](https://github.com/kiana-42324/SecureFlow/actions/runs/50997984424) — 28초, Python API 테스트와 React 빌드.
- [SecureFlow security gate #2](https://github.com/kiana-42324/SecureFlow/actions/runs/50997984482) — 42초, 정적 분석 및 의존성 검사.
push 트리거 실행을 확인했다. 실제 PR base 비교와 branch protection 설정은 아직 검증하지 않았다. 이후 이 문서만 수정하는 커밋은 CI 생략 태그를 사용한다.
