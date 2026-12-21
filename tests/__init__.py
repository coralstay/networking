# ---
# title: tests/__init__.py
# description: freeride/networking 테스트 패키지 진입점(unittest·pytest·arch-fitness 공통 모듈 해석)
# authors: [coralstay]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 저장소 루트에서 python3 -B -m unittest·pytest·arch-fitness.py가
#   tests 하위 모듈을 일관된 패키지 경로로 해석하게 한다.
#   참고: 『클린 소프트웨어』 (ADP/SRP), 『소프트웨어 아키텍처 The Hard Parts』 Ch.1, PEP 257,
#   Python unittest Discovery Docs (https://docs.python.org/3/library/unittest.html#test-discovery).
# [동작] tests 디렉토리를 표준 Python 패키지로 선언한다.
# [확인] python3 -B -m unittest, pytest, arch-fitness.py --strict tests,
#   ruff check --no-cache, source-header lint --strict . 통과.
# [한계] 실행 시 부작용이 없는 순수 패키지 마커이며 별도 초기화 로직을 두지 않는다.

"""Test package for freeride/networking canonical script verification."""
