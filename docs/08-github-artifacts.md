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
