"""Unit tests for the config checker. No network, no LLM."""
from app.skills.config import check_config


def run(tmp_path, dockerfile, name="Dockerfile"):
    (tmp_path / name).write_text(dockerfile)
    return {(f.rule_id, f.line) for f in check_config(tmp_path)}


def test_flags_all_problems_in_a_bad_dockerfile(tmp_path):
    bad = ("FROM python:latest\n\nENV DB_PASSWORD=shop_db_pass_2019\nENV FLASK_DEBUG=1\n"
           "WORKDIR /app\nCMD [\"python\"]\n")
    assert run(tmp_path, bad) == {
        ("latest-tag", 1), ("env-secret", 3), ("debug-enabled", 4), ("runs-as-root", 1)}


def test_clean_dockerfile_has_no_findings(tmp_path):
    good = ("FROM python:3.12-slim\nRUN useradd --create-home appuser\nWORKDIR /app\n"
            "USER appuser\nCMD [\"python\"]\n")
    assert run(tmp_path, good) == set()


def test_untagged_image_counts_as_latest(tmp_path):
    assert ("latest-tag", 1) in run(tmp_path, "FROM python\nUSER app\n")


def test_explicit_user_root_is_flagged_on_its_line(tmp_path):
    assert ("runs-as-root", 2) in run(tmp_path, "FROM python:3.12\nUSER root\n")


def test_multistage_only_final_stage_user_counts(tmp_path):
    df = ("FROM python:3.12 AS build\nRUN pip install x\n"
          "FROM python:3.12-slim\nUSER appuser\n")
    assert run(tmp_path, df) == set()


def test_stage_reference_and_scratch_are_not_latest(tmp_path):
    df = "FROM golang:1.22 AS build\nFROM scratch\nCOPY --from=build /a /a\nUSER 1000\n"
    assert run(tmp_path, df) == set()


def test_placeholder_env_and_non_secret_env_not_flagged(tmp_path):
    df = "FROM python:3.12\nENV API_TOKEN=change-me\nENV PORT=8000\nENV FLASK_DEBUG=0\nUSER app\n"
    assert run(tmp_path, df) == set()


def test_old_style_env_and_continuation_lines(tmp_path):
    df = "FROM python:3.12\nENV DEBUG true\nENV A=1 \\\n    SECRET_KEY=supersecretvalue\nUSER app\n"
    assert run(tmp_path, df) == {("debug-enabled", 2), ("env-secret", 3)}


def test_secret_value_is_masked(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\nENV DB_PASSWORD=shop_db_pass_2019\nUSER a\n")
    f = check_config(tmp_path)[0]
    assert "shop_db_pass_2019" not in str(f.to_dict())


def test_finds_dockerfiles_in_subfolders_and_variants(tmp_path):
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "Dockerfile.prod").write_text("FROM node:latest\nUSER node\n")
    (tmp_path / "README.md").write_text("FROM python:latest")
    findings = check_config(tmp_path)
    assert [(f.file, f.rule_id) for f in findings] == [("svc/Dockerfile.prod", "latest-tag")]


def test_no_dockerfile_means_no_findings(tmp_path):
    assert check_config(tmp_path) == []
