from aegisam.utils import shannon_entropy


def test_entropy_empty_and_repeated_data() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 4096) == 0.0


def test_entropy_uniform_byte_distribution() -> None:
    data = bytes(range(256)) * 8
    assert shannon_entropy(data) == 8.0

