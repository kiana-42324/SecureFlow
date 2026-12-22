# 02. 검사기 개발 및 기준선 (2026-12-22)

## 환경 구축
- Semgrep CE 1.190.0 설치 완료. 기본 홈 디렉터리가 읽기 전용이어서 XDG 설정 및 캐시를 작업 디렉터리로 지정.
- OSV-Scanner 2.8.1 Linux amd64 실행 확인.
- Aetheria 공개 저장소를 별도로 읽기 전용 목적의 임시 복사본으로 복제. 원본 수정, 배포, 푸시 없음.
- 기준 커밋: `7045d132b87e25da54b32fe978105c2a25c330d7`.

## 실제 검사
| 도구 | 결과 | 범위·해석 |
|---|---|---|
| Semgrep | 성공, 후보 0건, 2.174초 | 직접 작성한 3개 규칙으로 TypeScript/JavaScript 코드 제한 검사. 이 결과는 모든 소스의 안전성을 입증하지 않는다. |
| OSV-Scanner | 성공(취약점 발견 시 종료코드 1), 정규화 후보 3건, 2.479초 | npm lockfile 검사. 실제 서비스 도달성·조치 가능성·정오탐은 아직 검토 전. |

첫 Semgrep 실행에서는 JSX 검사 규칙 파싱 오류가 발생했으며 이를 실패로 기록했다. 수정된 규칙으로 재검사하여 종료코드 0을 확인했다. 오류가 있는 출력의 '0건'을 성공으로 해석하지 않는다.

원자료는 로컬 reports/에만 보존하며 Git에 커밋하지 않는다. 이 문서에는 취약점의 이름/버전/위치 및 증빙 소스를 적지 않았다. 실제 조치 또는 재검증은 수행하지 않았다.

## 재현
```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-scanners.txt
# 공식 OSV-Scanner v2.8.1을 설치하고 PATH에 배치
python scanners/scan.py --target /path/to/clean-checkout --project Aetheria --output reports/baseline
```
