from hypothesis import given, strategies as st

@given(st.integers())
def test_p(x):
    assert x == x
