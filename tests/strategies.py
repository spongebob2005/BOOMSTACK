"""Hypothesis strategies and settings that several test modules share."""

from hypothesis import HealthCheck, settings
from hypothesis import strategies as st

# For tests that run a whole step of a scan on every example.
FUZZ = settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.too_slow])

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=20),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=10), children, max_size=4)
    ),
    max_leaves=30,
)
