# 01. 요구사항 및 기술 설계 (2026-12-22)

## 목표와 범위
실제 개발 과정에서 발견한 보안 문제를 자동 검사→검토→조치→재검증으로 연결한다. 검사기는 직접 개발하지 않고 Semgrep CE 및 OSV-Scanner를 활용한다. Aetheria 원본 저장소/배포는 변경하지 않는다. 테스트 샘플과 실제 검사 결과는 구분하고 비공개·미조치 취약점 세부정보는 공개하지 않는다.

## 데이터 흐름
GitHub Actions 또는 로컬 실행 → 검사 산출물(Semgrep SARIF, OSV JSON) → Python 정규화 및 검사 상태 저장 → 정책 평가 → FastAPI → React 대시보드.

## 데이터 모델
Project(이름, 저장소), Scan(commit_sha, 도구, 상태, 검사 시간, 설정 식별자), Finding(도구별 식별자, CWE/CVE, 심각도, 위치/패키지, 상태), Observation(검사별 발견 항목), TriageEvent(검토·오탐·예외·조치 이력). MVP는 SQLite로 로컬 작동; Docker Compose PostgreSQL 지원은 드라이버와 컨테이너 실행 가능 여부에 따라 별도 검증한다.

## 보안 및 실패 안전
- 확인 범위: 소유하거나 허가받은 저장소의 로컬 사본만 검사. 외부 서비스 침투·운영 변경 없음.
- 검사 JSON/SARIF 파싱 실패와 검사 오류는 실패로 기록한다. 빈 결과만으로 완전한 안전을 주장하지 않는다.
- 같은 도구에서 성공한 전체 검사만 재검증에 사용한다. 실패 검사 결과가 기존 이슈를 해결 처리하면 안 된다.
- 취약점별 예외 사유·만료일을 기록하고 만료되면 다시 정책을 적용한다.
- 비밀값과 원문 소스는 결과 DB에 저장하지 않는다. 보고서 업로드 크기 제한. 서비스는 기본 127.0.0.1 바인딩.
- 운영 인증 및 RBAC는 확장 범위. DB·대시보드를 인터넷에 직접 노출하지 않는다.
- GitHub Actions 권한 최소화. PR 본문 등 사용자 문자열을 셸 명령으로 실행하지 않으며, 외부 fork에 비밀값을 주지 않는다.

## 검증 기준
1. 실제 정적 분석·의존성 검사 실행 결과를 출처 및 커밋과 함께 기록.
2. 합성 fixture로 중복·오탐·예외·신규 고위험 정책·실패 검사·재검증 시나리오 시험.
3. API와 웹 대시보드 실제 구동, 빌드 결과 확인.
4. 실제 스캔에서 확인된 결과와 합성 테스트는 명확히 구분.

## 레퍼런스
- https://docs.semgrep.dev/deployment/oss-deployment
- https://google.github.io/osv-scanner/
- https://docs.github.com/en/actions/reference/security/secure-use
- https://github.com/kiana-42324/Aetheria

## 환경 사전 점검
클라우드 컴퓨터: Python 3.12.16, Node v24.24.0, npm 11.21.3, Git 2.56.1. Docker CLI 미설치. GitHub CLI는 설치되어 있으나 로그인 상태가 아님. 별도 저장소 및 의존성 설치 준비 중.
