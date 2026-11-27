# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

import asyncio
import threading

import pytest

from app.metrics import Metrics, _histogram_boundaries, _metric_name, _resident_set_bytes, runtime_metrics_loop


def _reference_prometheus(snapshot):
    """Previous inclusive-bucket definition, independent of the sorted renderer."""
    lines = []
    for name, value in sorted(snapshot['counters'].items()):
        lines.append(f'particle_{_metric_name(name)}_total {value:g}')
    for name, value in sorted(snapshot['gauges'].items()):
        lines.append(f'particle_{_metric_name(name)} {value:g}')
    for name, values in sorted(snapshot['samples'].items()):
        metric = 'particle_' + _metric_name(name)
        for boundary in _histogram_boundaries(name):
            lines.append(f'{metric}_bucket{{le="{boundary:g}"}} {sum(value <= boundary for value in values)}')
        lines.extend([f'{metric}_bucket{{le="+Inf"}} {len(values)}',
                      f'{metric}_count {len(values)}', f'{metric}_sum {sum(values):g}'])
    return '\n'.join(lines) + '\n'


@pytest.mark.parametrize('name', ['request_seconds', 'process_cpu_percent', 'items', 'Queue-Time_seconds'])
def test_prometheus_sorted_buckets_preserve_boundary_equals_duplicates_overflow_and_names(name):
    metrics = Metrics()
    bounds = _histogram_boundaries(name)
    values = [bounds[-1] + 100, *reversed(bounds), -1, *bounds, bounds[0], 0]
    metrics.increment('Counter-Name', 3)
    metrics.gauge('Gauge.Name', 2.5)
    for value in values:
        metrics.observe(name, value)
    before = metrics.snapshot()
    assert metrics.render_prometheus() == _reference_prometheus(before)
    assert metrics.snapshot() == before
    assert len(before['samples'][name]) == len(values)


def test_scoped_scrape_totals_and_byte_gauges_preserve_exact_integers():
    metrics = Metrics()
    metrics.increment("requests", 1_000_001)
    metrics.gauge("rss_bytes", 141_422_592)
    exported = metrics.render_prometheus(counters={"signature_cache_hits": 2**53 - 1})
    assert exported.splitlines() == ["particle_requests_total 1000001",
                                     "particle_signature_cache_hits_total 9007199254740991",
                                     "particle_rss_bytes 141422592"]
    assert "signature_cache_hits" not in metrics.snapshot()["counters"]


def test_selected_counters_do_not_copy_samples_or_create_missing_metrics():
    metrics = Metrics()
    metrics.increment("known", 3)
    metrics.observe("duration", .2)
    before = metrics.snapshot()
    metrics.snapshot = lambda: pytest.fail("selected read copied all samples")
    selected = metrics.counter_values(("known", "missing"))
    assert selected == {"known": 3, "missing": None}
    selected["known"] = 99
    del metrics.snapshot
    assert metrics.snapshot() == before


def test_prometheus_render_preserves_rolling_eviction_original_sum_and_empty_output():
    metrics = Metrics()
    assert metrics.render_prometheus() == '\n'
    values = [(-1 if index % 2 else 1) * (index % 193) / 1000 for index in range(5000)]
    for value in values:
        metrics.observe('rolling_seconds', value)
    for value in (float('nan'), float('inf'), -float('inf')):
        metrics.observe('rolling_seconds', value)
    before = metrics.snapshot()
    assert before['samples']['rolling_seconds'] == values[-4096:]
    assert metrics.render_prometheus() == _reference_prometheus(before)
    assert metrics.snapshot() == before


def test_prometheus_render_uses_one_isolated_snapshot_during_concurrent_observations():
    metrics = Metrics()
    for value in (.1, .1, .25, 2):
        metrics.observe('request_seconds', value)
    original_snapshot = metrics.snapshot
    before = original_snapshot()
    copied, written = threading.Event(), threading.Event()
    def concurrent_writer():
        if copied.wait(2):
            metrics.observe('request_seconds', 100)
            metrics.observe('new_seconds', .001)
            metrics.increment('new_counter')
            written.set()
    def snapshot_then_write():
        captured = original_snapshot()
        copied.set()
        assert written.wait(2)
        return captured
    writer = threading.Thread(target=concurrent_writer)
    writer.start()
    metrics.snapshot = snapshot_then_write
    try:
        assert metrics.render_prometheus() == _reference_prometheus(before)
    finally:
        metrics.snapshot = original_snapshot
        writer.join(2)
    assert not writer.is_alive() and written.is_set()
    assert original_snapshot()['samples']['request_seconds'] == [.1, .1, .25, 2, 100]
    assert 'particle_new_seconds_count 1' in metrics.render_prometheus()


def test_prometheus_samples_use_aggregatable_histograms():
    metrics = Metrics()
    for value in (0.01, 0.02, 0.03, 0.5):
        metrics.observe("event_loop_lag_seconds", value)
    rendered = metrics.render_prometheus()
    assert 'particle_event_loop_lag_seconds_bucket{le="0.1"} 3' in rendered
    assert 'particle_event_loop_lag_seconds_bucket{le="+Inf"} 4' in rendered
    assert "particle_event_loop_lag_seconds_count 4" in rendered
    assert metrics.quantile("event_loop_lag_seconds", 0.99) == 0.5


def test_event_loop_histogram_resolves_strict_sub_100ms_gate():
    metrics = Metrics()
    metrics.observe("event_loop_lag_seconds", 0.061)
    rendered = metrics.render_prometheus()
    assert 'particle_event_loop_lag_seconds_bucket{le="0.06"} 0' in rendered
    assert 'particle_event_loop_lag_seconds_bucket{le="0.07"} 1' in rendered
    assert 'particle_event_loop_lag_seconds_bucket{le="0.099"} 1' in rendered


def test_runtime_metrics_sampler_records_lag_cpu_and_rss():
    async def run():
        metrics = Metrics()
        task = asyncio.create_task(runtime_metrics_loop(metrics, 0.01))
        await asyncio.sleep(0.13)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        return metrics.snapshot()

    snapshot = asyncio.run(run())
    assert snapshot["samples"]["event_loop_lag_seconds"]
    assert snapshot["samples"]["process_cpu_percent"]
    assert _resident_set_bytes() > 0

@pytest.mark.parametrize(("platform", "peak", "expected"), [
    ("darwin", 10 * 1024**2, (10 * 1024**2, "peak")),
    ("linux", 10 * 1024, (10 * 1024**2, "peak")),
    ("darwin", 0, (0, "unavailable")),
])
def test_rss_rusage_fallback_units_and_provenance(monkeypatch, platform, peak, expected):
    import sys
    from types import SimpleNamespace
    from app import metrics as sampler

    def no_proc(path):
        raise FileNotFoundError(path)

    monkeypatch.setattr(sampler, "os", SimpleNamespace(name="posix"))
    monkeypatch.setattr(sampler, "sys", SimpleNamespace(platform=platform))
    monkeypatch.setattr(sampler, "Path", no_proc)
    monkeypatch.setitem(sys.modules, "resource", SimpleNamespace(RUSAGE_SELF=0,
        getrusage=lambda _: SimpleNamespace(ru_maxrss=peak)))
    assert sampler._resident_set_sample() == expected
    assert sampler._resident_set_bytes() == expected[0]


def test_rss_procfs_current_and_unavailable_probe(monkeypatch):
    import sys
    from types import SimpleNamespace
    from app import metrics as sampler

    def page_size(name):
        assert name == "SC_PAGE_SIZE"
        return 4096

    monkeypatch.setattr(sampler, "os", SimpleNamespace(name="posix", sysconf=page_size))
    monkeypatch.setattr(sampler, "Path", lambda _: SimpleNamespace(read_text=lambda **_: "2000 120 0"))
    monkeypatch.setitem(sys.modules, "resource", None)
    assert sampler._resident_set_sample() == (120 * 4096, "current")
    monkeypatch.setattr(sampler, "Path", lambda _: SimpleNamespace(read_text=lambda **_: ""))
    assert sampler._resident_set_sample() == (0, "unavailable")


def test_rss_failed_poll_preserves_last_readiness_and_true_peak():
    from types import SimpleNamespace
    from app.config import Config
    from app.health import readiness_reasons

    value = Metrics()
    hub = SimpleNamespace(session_count=lambda: 0)
    config = Config(readiness_rss_bytes=16 * 1024**2)
    for size, kind, flags, last, peak, pressured in (
            (0, "unavailable", (0,0), 0, 0, False),
            (12 * 1024**2, "current", (1,0), 12, 12, False),
            (33 * 1024**2, "peak", (0,1), 33, 33, True),
            (0, "unavailable", (0,0), 33, 33, True),
            (8 * 1024**2, "current", (1,0), 8, 33, False)):
        value.record_process_rss(size, kind)
        gauges = value.snapshot()["gauges"]
        assert (gauges["process_rss_sample_current"], gauges["process_rss_sample_peak_only"]) == flags
        assert gauges.get("process_rss_bytes", 0) == last * 1024**2
        assert gauges.get("process_rss_peak_bytes", 0) == peak * 1024**2
        assert ("memory-pressure" in readiness_reasons(hub, config, value)) is pressured
