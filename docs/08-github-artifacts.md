# 08. GitHub Actions 결과 자동 수집

## 구현
- push/수동 실행(비공개 저장소, PR 제외)에서 Semgrep·OSV 보고서의 필요한 메타데이터만 추출한다. 원본 코드·스캐너 메시지·메타변수·비밀값을 업로드하지 않는다.
- GitHub Actions artifact `secureflow-reports`로 7일 보존. 저장소가 공개로 전환되면 artifact 업로드를 하지 않는다.
- GitHub REST API로 완료된 security.yml 실행과 artifact를 조회, ZIP으로 내려받고 head SHA, 소유 저장소, 브랜치, 실행 유형, 보고서 형식, 아카이브 크기 등을 검증한다. 압축을 파일 시스템에 풀지 않고 허용된 두 JSON 파일만 파싱한다.
- 외부 저장소 redirect에는 Authorization 헤더를 전달하지 않는다. 제공되는 artifact digest를 검사한다. 결과는 localhost API로만 전달한다.
- artifact별 source ID와 payload digest를 데이터베이스에 저장하여 같은 결과 재수집 시 중복 검사 이력을 생성하지 않는다. 같은 ID에 다른 내용이면 409로 차단.
- `--latest`는 가장 최근 완료된 자체 저장소 브랜치 보안 워크플로를 조회하고 `--watch`는 지정 주기로 반복 수집한다. 지속 보존은 PostgreSQL/SQLite DB 담당. 서비스는 로컬 전용으로 실행한다.

## 실행
선택한 저장소만 허용한 fine-grained GitHub token의 Actions read 권한을 사용한다. 토큰은 코드·환경 파일·보고서·채팅에 포함하지 않는다. OS 환경변수 또는 로컬 비밀 관리 수단으로 주입한다.
```sh
# SecureFlow API 실행 상태에서:
PYTHONPATH=backend python -m secureflow.artifacts --repo OWNER/REPO --run-id 12345
PYTHONPATH=backend python -m secureflow.artifacts --repo OWNER/REPO --latest --watch 120
# 이미 인증된 다른 도구로 받은 ZIP의 가져오기 (메타데이터 검증 후):
PYTHONPATH=backend python -m secureflow.artifacts --repo OWNER/REPO --archive /path/report.zip --artifact-id 123 --head-sha <verified sha>
```

GitHub의 [Artifacts REST API](https://docs.github.com/en/rest/actions/artifacts) 참고. 현재는 GitHub 연결 도구의 읽기 권한을 이용해 실물 산출물을 검증하는 경로와, 사용자가 직접 주입할 최소 권한 토큰으로 실행하는 CLI를 구분한다. 인증 토큰이 없는 환경에서 API 요청을 실제 수행했다고 주장하지 않는다.

## 원격 통합 검증 설계
개인 토큰을 요구하지 않는 실제 REST 통합 테스트를 위해 별도의 `workflow_run` 검증을 추가했다. 자체 비공개 저장소 main의 push 또는 수동 보안 검사만 대상으로 제한하고, Actions read 및 contents read의 GitHub 실행 토큰을 사용한다. 독립 SQLite DB를 실행해 실제 artifact를 두 번 수집하고 두 검사 레코드만 남는지 검증한다. 이 테스트의 DB는 CI 실행 후 폐기된다. 사용자의 지속적 로컬 수집에는 앞서 설명한 최소 권한 토큰과 `--watch`가 필요하다.

로컬 테스트는 SQLite와 PostgreSQL 17.12 각각 13/13 통과했다. 원격 PostgreSQL 서비스 테스트와 artifact import verification 결과는 확인 후 기록한다.

## 실제 원격·로컬 통합 검증 (2026-12-22)

- [GitHub Actions validation run 50999697330](https://github.com/kiana-42324/SecureFlow/actions/runs/50999697330): SQLite 13개 테스트, React 빌드, PostgreSQL 17 서비스 기반 테스트 모두 성공.
- [security gate 50999697423](https://github.com/kiana-42324/SecureFlow/actions/runs/50999697423): SAST/SCA, 최소화 artifact 업로드 성공. 이 실행의 artifact ID 17522416903은 671 바이트.
- [import verification 50999772379](https://github.com/kiana-42324/SecureFlow/actions/runs/50999772379): 앞선 security run 50999651312의 실제 GitHub artifact에 자체 실행 토큰으로 인증, 다운로드, 검증, 로컬 API로 2개 검사 저장. 두 번째 수집에서도 같은 검사 ID가 유지되고 duplicate=true, 총 2개 기록 검증 성공.
- 클라우드 컴퓨터에서도 연결된 GitHub 도구로 별도의 실제 artifact ID 17522416903을 내려받아 GitHub 제공 SHA-256과 일치 확인. SecureFlow CLI로 PostgreSQL 17.12의 테스트 DB에 두 번 가져오기 실행; 두 검사 모두 성공, 두 번째는 중복 처리, 최종 정확히 2개 기록 확인. 개인 토큰을 조회하거나 발급하지 않았다.

### 문제 해결 기록
첫 import workflow는 아직 artifact 모듈이 없었던 과거 보안 검사 커밋의 완료 이벤트를 받아 실패했다. 이후 현재 모듈이 존재하는 실제 artifact의 인증 가져오기는 성공했다. 과거 커밋을 다시 처리할 경우 계약 파일 부재를 명시하고 테스트를 건너뛰도록 가드를 추가했다.
클라우드 로컬 가져오기는 HTTPX의 환경 SOCKS proxy 의존성 때문에 첫 시도가 실패했다. 로컬 API 클라이언트를 trust_env=False로 분리해 프록시를 경유하지 않게 하고 GitHub 원격 클라이언트에는 환경 프록시를 허용하며 SOCKS 의존성을 명시했다. 재실행 성공. 로컬·원격 실제 경로와 장기 서비스 실행은 구분한다.


## 최종 보완 커밋 원격 검증

커밋 `09a6d96f7e98c806c2bb1418b4faa5e93d189f0b`의 [SQLite/React/PostgreSQL 검증](https://github.com/kiana-42324/SecureFlow/actions/runs/51000172073), [보안 검사 및 artifact 업로드](https://github.com/kiana-42324/SecureFlow/actions/runs/51000171988), [실제 GitHub 인증 다운로드 및 중복 수집 검증](https://github.com/kiana-42324/SecureFlow/actions/runs/51000279743) 모두 성공을 확인했다. 해당 문서만 추가하는 커밋은 CI를 생략한다.
