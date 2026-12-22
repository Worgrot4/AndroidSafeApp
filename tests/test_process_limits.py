import os
from unittest.mock import Mock

import pytest

from androidsafe.config import AnalysisLimits
from androidsafe.process_limits import apply_process_limits


@pytest.mark.skipif(os.name != "posix", reason="POSIX resource API")
@pytest.mark.parametrize("platform,address_space,expected_as", [
    ("darwin", True, False), ("linux", True, True), ("linux", False, False),
])
def test_platform_resource_support(
    monkeypatch: pytest.MonkeyPatch, platform: str, address_space: bool, expected_as: bool,
) -> None:
    import resource

    setter = Mock()
    monkeypatch.setattr("androidsafe.process_limits.sys.platform", platform)
    monkeypatch.setattr(resource, "setrlimit", setter)
    apply_process_limits(AnalysisLimits(), address_space=address_space)
    resources = {call.args[0] for call in setter.call_args_list}
    assert (resource.RLIMIT_AS in resources) is expected_as
    assert resource.RLIMIT_CPU in resources
    assert resource.RLIMIT_CORE in resources
