from __future__ import annotations

import pytest

from agentsec.guards.rails_production_config_unsafe import RailsProductionConfigUnsafeGuard
from tests._timing import assert_growth
from tests.guards._common import *  # noqa: F401,F403

_R = "rails-production-config-unsafe/"


def _run(tmp_path: Path, path: str, text: str) -> list[Finding]:
    p = tmp_path / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return RailsProductionConfigUnsafeGuard().run(tmp_path, mkprofile(tmp_path, features={"ruby"}))


def _rules(out: list[Finding]) -> list[str]:
    return [f.rule.removeprefix(_R) for f in out]


_PROD = "config/environments/production.rb"
_INIT = "config/initializers/cookies_serializer.rb"


def test_detailed_exceptions_in_production_is_medium(tmp_path: Path) -> None:
    text = "Rails.application.configure do\n  config.consider_all_requests_local = true\nend\n"
    out = _run(tmp_path, _PROD, text)
    assert _rules(out) == ["detailed-exceptions-in-production"] and out[0].severity == "medium"
    assert out[0].location.replace("\\", "/") == f"{_PROD}:2"


@pytest.mark.parametrize(("path", "line"), [
    (_INIT, "Rails.application.config.action_dispatch.cookies_serializer = :marshal\n"),
    ("config/application.rb", "    config.action_dispatch.cookies_serializer = :marshal\n"),
    ("apps/web/config/initializers/cookies.rb", "Rails.application.config.action_dispatch.cookies_serializer = :marshal\n"),
])
def test_marshal_cookie_serializer_is_high(tmp_path: Path, path: str, line: str) -> None:
    out = _run(tmp_path, path, line)
    assert _rules(out) == ["marshal-cookie-serializer"] and out[0].severity == "high"


@pytest.mark.parametrize(("path", "text"), [
    # FP-bait: the safe values, other environments, the setting only in a comment, and
    # the same lines outside the config files Rails reads.
    (_PROD, "  config.consider_all_requests_local = false\n"),
    ("config/environments/development.rb", "  config.consider_all_requests_local = true\n"),
    ("config/environments/test.rb", "  config.consider_all_requests_local = true\n"),
    (_PROD, "  # config.consider_all_requests_local = true\n"),
    (_INIT, "Rails.application.config.action_dispatch.cookies_serializer = :json\n"),
    (_INIT, "Rails.application.config.action_dispatch.cookies_serializer = :hybrid\n"),
    (_INIT, "Rails.application.config.action_dispatch.cookies_serializer = :message_pack\n"),
    (_INIT, "# Rails.application.config.action_dispatch.cookies_serializer = :marshal\n"),
    # a path that only ends like a config file is not one
    ("myconfig/application.rb", "Rails.application.config.action_dispatch.cookies_serializer = :marshal\n"),
    ("app/myconfig/environments/production.rb", "  config.consider_all_requests_local = true\n"),
    ("spec/dummy/config/environments/production.rb", "  config.consider_all_requests_local = true\n"),
])
def test_safe_or_out_of_scope_settings_are_silent(tmp_path: Path, path: str, text: str) -> None:
    assert _run(tmp_path, path, text) == []


def test_marshal_in_production_rb_is_also_read(tmp_path: Path) -> None:
    text = "  config.consider_all_requests_local = true\n  config.action_dispatch.cookies_serializer = :marshal\n"
    assert sorted(_rules(_run(tmp_path, _PROD, text))) == ["detailed-exceptions-in-production", "marshal-cookie-serializer"]


def test_pragma_on_the_line_or_above(tmp_path: Path) -> None:
    same = "  config.consider_all_requests_local = true # security: allow-rails-production-config\n"
    above = "  # security: allow-rails-production-config (internal admin host only)\n  config.consider_all_requests_local = true\n"
    assert _run(tmp_path, _PROD, same) == []
    assert _run(tmp_path, "other/" + _PROD, above) == []


def test_pragma_in_a_string_does_not_suppress(tmp_path: Path) -> None:
    text = '  NOTE = "security: allow-rails-production-config"\n  config.consider_all_requests_local = true\n'
    assert _rules(_run(tmp_path, _PROD, text)) == ["detailed-exceptions-in-production"]


def test_not_applicable_without_ruby(tmp_path: Path) -> None:
    assert not RailsProductionConfigUnsafeGuard().applies(mkprofile(tmp_path, features={"python"}))



@pytest.mark.parametrize("text", [
    # a =begin/=end block and a heredoc body are not live config
    "=begin\n  config.consider_all_requests_local = true\n=end\n",
    "DOC = <<~TEXT\n  config.consider_all_requests_local = true\nTEXT\n",
    "x = <<-'EOS'\n  config.consider_all_requests_local = true\n  EOS\n",
])
def test_a_block_comment_or_heredoc_is_silent(tmp_path: Path, text: str) -> None:
    assert _run(tmp_path, _PROD, text) == []


@pytest.mark.parametrize("text", [
    "=begin\nnotes\n=end\n  config.consider_all_requests_local = true\n",
    "DOC = <<~TEXT\n  notes\nTEXT\n  config.consider_all_requests_local = true\n",
    "a = b << c\n  config.consider_all_requests_local = true\n",  # a shift is not a heredoc
    # a singleton class is not a heredoc, so nothing under it is blanked to the end of the file
    "class <<self\n  def on; end\nend\n  config.consider_all_requests_local = true\n",
    "class<<self\n  def on; end\nend\n  config.consider_all_requests_local = true\n",
    # an opener whose terminator never comes is code, not a heredoc that runs to the end
    "items <<b\n  config.consider_all_requests_local = true\n",
    'note = "write <<EOS to start one"\n  config.consider_all_requests_local = true\n',
])
def test_the_setting_after_a_block_or_heredoc_still_fires(tmp_path: Path, text: str) -> None:
    out = _run(tmp_path, _PROD, text)
    assert _rules(out) == ["detailed-exceptions-in-production"]
    assert out[0].location.replace("\\", "/").endswith(f":{text.count(chr(10))}")


@pytest.mark.parametrize("opener", ["class <<self", "class<<self"])
def test_a_singleton_class_body_is_code_even_with_a_bare_self_line(tmp_path: Path, opener: str) -> None:
    # read as a heredoc, the bare `self` would terminate it and hide the setting above it
    text = f"{opener}\n  config.consider_all_requests_local = true\n  self\nend\n"
    out = _run(tmp_path, _PROD, text)
    assert _rules(out) == ["detailed-exceptions-in-production"]
    assert out[0].location.replace("\\", "/").endswith(":2")


def test_the_second_of_two_heredocs_on_one_line_is_silent(tmp_path: Path) -> None:
    text = "run(<<~A, <<~B)\n  one\nA\n  config.consider_all_requests_local = true\nB\n"
    assert _run(tmp_path, _PROD, text) == []


def test_unterminated_heredoc_openers_stay_linear(tmp_path: Path) -> None:
    from agentsec.guards.rails_production_config_unsafe import _code_lines

    def scan(n: int) -> None:
        _code_lines("".join(f"x <<T{k}\n" for k in range(n)))

    assert_growth(scan, [2000, 4000, 8000, 16000], expected="linear")


def test_a_marshal_serializer_in_a_heredoc_is_silent(tmp_path: Path) -> None:
    text = "TEMPLATE = <<~RUBY\n  config.action_dispatch.cookies_serializer = :marshal\nRUBY\n"
    assert _run(tmp_path, _INIT, text) == []
