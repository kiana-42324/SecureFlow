# 07. 에테리아 의존성 취약점 조치·재검증 사례 (2026-12-22)

> 사용자 소유 공개 프로젝트의 별도 로컬 사본에서만 수정. 운영 배포 및 원본 GitHub 저장소에는 아직 반영하지 않았다. 이 기록은 비공개 SecureFlow 저장소에만 보존한다. 실제 공격·재현은 수행하지 않았다.

## 검토 및 조치
기준 커밋 `7045d132b87e25da54b32fe978105c2a25c330d7`의 package-lock.json에 포함된 개발/빌드 의존성에 대해 OSV 결과와 GitHub의 보안 공지에 기재된 영향·수정 버전을 대조했다.

| 구성요소 | 기존 | 조치 버전 | 공개 공지 |
|---|---|---|---|
| Vite | 6.4.4 | 6.4.6 | [GHSA-8g5g-mxqh-grgj](https://github.com/vitejs/vite/security/advisories/GHSA-8g5g-mxqh-grgj), [GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) |
| semver (transitive) | 6.3.1 | 6.3.2 | [GHSA-rfgr-cjwv-66j6](https://github.com/advisories/GHSA-rfgr-cjwv-66j6) |

이들은 빌드/개발 도구에 관한 후보로, 현재 정적 운영 사이트가 개발 서버나 공격 경로를 외부에 노출한다는 증거는 없다. 따라서 위험도는 공급망 보안 및 개발 환경 기준으로 검토하고 수정했다. npm 업데이트는 기존 semver 범위를 유지하고 package-lock.json만 변경했다.

로컬 수정 커밋: `19363e2169967d5b12ccd0024ae5df268f69a3aa`. [검토용 패치](../examples/aetheria/dependency-remediation.patch)는 기준 소스에서 `git apply --check`로 적용 가능 확인. 다른 저장소에 자동 패치를 적용하거나 공개 저장소를 변경하지 않았다.

## 검증 결과
| 지표 | 기준 | 수정 사본 |
|---|---:|---:|
| Semgrep CE 후보 (3개 제한 규칙) | 0 | 0 |
| OSV-Scanner 신규/기존 후보 | 3 | 0 |
| OSV 실행 | 성공 (발견 exit 1), 3.011s | 성공 exit 0, 2.485s |
| SecureFlow gate (SAST/SCA) | 기준선 | PASS / PASS |

동일 검사기·규칙·scope에서 기준 및 수정 사본을 다시 실행했다. PostgreSQL 17.12와 FastAPI를 이용해 실제 네 검사 보고서를 저장하고, SCA 비교에서 신규 0·미관찰 3·지속 0을 확인했다. 세 항목 각각 수정 및 테스트 근거를 기록한 뒤 수동 재검증 처리하여 3개 해결 상태, 정책 PASS를 확인했다. **이는 격리된 수정 사본에 대한 결과이지 원본 배포의 조치 완료가 아니다.**

### 회귀 테스트 (수정 사본)
- npm ci 성공
- npm test: 엔진 테스트 PASS, 144개 생애 완료
- activityFlow 테스트: PASS, 시드 10,000개 중 추가 이벤트 5,004회
- TypeScript + Vite 프로덕션 빌드: PASS, Vite 6.4.6
- 실제 서비스 변경·배포 없음

상세 원본 스캐너 산출물은 reports/ 로컬에만 보존했다. 취약점이 탐지되지 않는다는 결과는 스캐너 DB와 범위에 한정되며 모든 보안 문제의 부재를 증명하지 않는다.
