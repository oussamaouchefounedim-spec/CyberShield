import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from random import Random

import pytest

from social_links import SOCIAL_LINKS, SOCIAL_PROMOTION_POLICY
from social_promotions import (
    SOCIAL_IDS,
    SocialPromotionScheduler,
    SocialPromotionStore,
    default_state,
)


def scheduler(store, *, probability=1.0, seed=1):
    policy = dict(SOCIAL_PROMOTION_POLICY)
    policy["probability_per_eligible_session"] = probability
    return SocialPromotionScheduler(store, policy=policy, rng=Random(seed))


def eligible_inputs(now=None, **changes):
    values = {
        "now": now or datetime(2026, 12, 25, tzinfo=UTC),
        "runtime_seconds": 301,
        "idle_seconds": 61,
        "safe_to_show": True,
        "session_id": "test-session",
    }
    values.update(changes)
    return values


def test_initial_state_is_created_and_valid(tmp_path):
    store = SocialPromotionStore(tmp_path)
    assert store.available
    assert store.state == default_state()
    assert json.loads(store.path.read_text(encoding="utf-8")) == default_state()


def test_v1_state_migrates_without_losing_social_history(tmp_path):
    path = tmp_path / "core" / "social_promotions.json"
    path.parent.mkdir(parents=True)
    previous = {
        "version": 1,
        "opened": {social_id: social_id == "github" for social_id in SOCIAL_IDS},
        "last_promotion": "2026-12-20T12:00:00+00:00",
        "last_session": "previous-session",
        "promotion_count": 2,
        "completed": False,
    }
    path.write_text(json.dumps(previous), encoding="utf-8")

    store = SocialPromotionStore(tmp_path)

    assert store.available
    assert store.state["opened"]["github"] is True
    assert store.state["promotion_count"] == 2
    assert store.state["promotions_enabled"] is True
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 2


def test_social_promotions_can_be_disabled_and_persisted(tmp_path):
    store = SocialPromotionStore(tmp_path)
    store.set_promotions_enabled(False)

    assert store.eligible_ids == ()
    assert scheduler(store).choose(**eligible_inputs()) is None
    assert SocialPromotionStore(tmp_path).state["promotions_enabled"] is False


def test_social_promotion_preference_rejects_non_boolean_values(tmp_path):
    with pytest.raises(ValueError):
        SocialPromotionStore(tmp_path).set_promotions_enabled(1)


def test_existing_settings_are_left_untouched(tmp_path):
    core = tmp_path / "core"
    core.mkdir()
    settings = core / "settings.json"
    settings.write_text('{"theme":"dark","volume":4}', encoding="utf-8")
    before = settings.read_bytes()
    SocialPromotionStore(tmp_path).mark_opened("github")
    assert settings.read_bytes() == before


def test_opened_links_survive_store_recreation(tmp_path):
    first = SocialPromotionStore(tmp_path)
    first.mark_opened("github")
    second = SocialPromotionStore(tmp_path)
    assert second.state["opened"]["github"] is True
    assert "github" not in second.eligible_ids


@pytest.mark.parametrize("social_id", SOCIAL_IDS)
def test_each_profile_can_be_remembered_after_restart(tmp_path, social_id):
    SocialPromotionStore(tmp_path).mark_opened(social_id)
    assert SocialPromotionStore(tmp_path).state["opened"][social_id] is True


def test_all_four_opened_marks_completion_and_stops(tmp_path):
    store = SocialPromotionStore(tmp_path)
    for social_id in SOCIAL_IDS:
        store.mark_opened(social_id)
    assert store.state["completed"] is True
    assert store.eligible_ids == ()
    assert scheduler(store).choose(**eligible_inputs()) is None


def test_unknown_profile_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        SocialPromotionStore(tmp_path).mark_opened("unknown")


def test_corrupt_state_is_preserved_and_prompts_are_disabled(tmp_path):
    path = tmp_path / "core" / "social_promotions.json"
    path.parent.mkdir(parents=True)
    path.write_text("{broken", encoding="utf-8")
    before = path.read_bytes()
    store = SocialPromotionStore(tmp_path)
    assert not store.available
    assert store.eligible_ids == ()
    assert path.read_bytes() == before


def test_unsupported_schema_is_not_silently_reset(tmp_path):
    path = tmp_path / "core" / "social_promotions.json"
    path.parent.mkdir(parents=True)
    data = default_state()
    data["version"] = 999
    original = json.dumps(data).encode()
    path.write_bytes(original)
    store = SocialPromotionStore(tmp_path)
    assert not store.available
    assert path.read_bytes() == original


def test_concurrent_profile_marks_are_serialized(tmp_path):
    store = SocialPromotionStore(tmp_path)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(store.mark_opened, SOCIAL_IDS))
    assert all(results)
    assert all(SocialPromotionStore(tmp_path).state["opened"].values())


def test_failed_atomic_write_does_not_change_memory_or_file(tmp_path, monkeypatch):
    store = SocialPromotionStore(tmp_path)
    before_file = store.path.read_bytes()
    before_state = store.state

    def fail(_state):
        raise OSError("disk unavailable")

    monkeypatch.setattr(store, "_write", fail)
    with pytest.raises(OSError):
        store.mark_opened("github")
    assert store.path.read_bytes() == before_file
    assert store.state == before_state


def test_runtime_gate_blocks_prompt(tmp_path):
    choice = scheduler(SocialPromotionStore(tmp_path)).choose(
        **eligible_inputs(runtime_seconds=299)
    )
    assert choice is None


def test_idle_gate_blocks_prompt(tmp_path):
    choice = scheduler(SocialPromotionStore(tmp_path)).choose(
        **eligible_inputs(idle_seconds=59)
    )
    assert choice is None


def test_unsafe_operation_does_not_consume_eligible_attempt(tmp_path):
    candidate = scheduler(SocialPromotionStore(tmp_path))
    assert candidate.choose(**eligible_inputs(safe_to_show=False)) is None
    assert candidate.choose(**eligible_inputs()) in SOCIAL_IDS


def test_random_no_show_consumes_only_this_session(tmp_path):
    candidate = scheduler(SocialPromotionStore(tmp_path), probability=0, seed=1)
    assert candidate.choose(**eligible_inputs()) is None
    assert candidate.choose(**eligible_inputs()) is None
    assert candidate.store.state["promotion_count"] == 0


def test_candidate_is_selected_from_unopened_profiles(tmp_path):
    store = SocialPromotionStore(tmp_path)
    store.mark_opened("github")
    choice = scheduler(store).choose(**eligible_inputs())
    assert choice in set(SOCIAL_IDS) - {"github"}


def test_opened_profile_is_never_selected_again(tmp_path):
    store = SocialPromotionStore(tmp_path)
    store.mark_opened("github")
    for seed in range(10):
        assert scheduler(store, seed=seed).choose(**eligible_inputs()) != "github"


def test_one_prompt_maximum_per_session(tmp_path):
    store = SocialPromotionStore(tmp_path)
    candidate = scheduler(store)
    assert candidate.choose(**eligible_inputs()) in SOCIAL_IDS
    assert candidate.choose(**eligible_inputs()) is None
    assert store.state["promotion_count"] == 1


def test_cooldown_blocks_until_seventy_two_hours(tmp_path):
    store = SocialPromotionStore(tmp_path)
    first = datetime(2026, 12, 20, tzinfo=UTC)
    store.record_promotion("old", first)
    candidate = scheduler(store)
    assert candidate.choose(**eligible_inputs(now=first + timedelta(hours=71))) is None
    assert candidate.choose(**eligible_inputs(now=first + timedelta(hours=72))) in SOCIAL_IDS


def test_promotion_metadata_is_persisted_before_display(tmp_path):
    store = SocialPromotionStore(tmp_path)
    now = datetime(2026, 12, 25, tzinfo=UTC)
    candidate = scheduler(store)
    assert candidate.choose(**eligible_inputs(now=now, session_id="calm-session"))
    reloaded = SocialPromotionStore(tmp_path)
    assert reloaded.state["last_session"] == "calm-session"
    assert reloaded.state["promotion_count"] == 1
    assert reloaded.state["last_promotion"] == now.isoformat()


def test_naive_timestamp_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        scheduler(SocialPromotionStore(tmp_path)).choose(
            **eligible_inputs(now=datetime(2026, 12, 25))
        )


def test_temporary_cleanup_does_not_remove_social_memory(tmp_path):
    user_data = tmp_path / "user-data"
    temporary = tmp_path / "temporary-history"
    store = SocialPromotionStore(user_data)
    store.mark_opened("instagram")
    temporary.mkdir()
    (temporary / "history.json").write_text("{}", encoding="utf-8")
    (temporary / "history.json").unlink()
    assert SocialPromotionStore(user_data).state["opened"]["instagram"] is True


def test_social_catalog_is_exactly_the_four_configured_profiles():
    assert {item["id"] for item in SOCIAL_LINKS["items"]} == {
        "github", "linkedin", "instagram", "tiktok"
    }
    assert len(SOCIAL_LINKS["items"]) == 4
