# 06. PostgreSQL 실환경 검증 (2026-12-22)

클라우드 컴퓨터에는 Docker CLI가 없지만 Debian 13 amd64 환경에서 [Debian 공식 PostgreSQL 17.12 패키지](https://packages.debian.org/trixie/amd64/postgresql-17/download)를 임시 디렉터리로 직접 내려받아 SHA-256 확인 후 dpkg-deb로 추출했다. 시스템 전체에 패키지를 설치하거나 운영 DB를 변경하지 않았다.

- PostgreSQL 17.12 서버 및 initdb 실행 성공.
- 최초 Unix 소켓 생성은 실행환경 제약으로 실패했으나, 해당 임시 DB를 127.0.0.1:55432에만 바인딩하고 서버와 테스트를 같은 실행에서 실행해 연결했다. 외부 네트워크 접근 및 지속 운영은 하지 않는다.
- 초기 테스트 연결의 URI 인코딩 문제(공백을 +로 표현)를 수정했다.
- PostgreSQL 대상으로 기존 6개 테스트 6/6 통과(0.324초). 테스트별 무작위 임시 스키마 생성/제거, 로컬 SQLite도 계속 지원.
- Compose 구동 자체는 Docker CLI 미설치로 로컬에서 검증하지 못했다; 실제 PostgreSQL 엔진/psycopg API 연동은 통과했다.

재현: 별도 테스트 PostgreSQL DB에만 `SECUREFLOW_TEST_POSTGRES_URL` 환경 변수를 설정한 뒤 `bash scanners/test_postgres.sh` 실행.
