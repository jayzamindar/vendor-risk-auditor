"""OpenTelemetry tracing and metrics instrumentation with clean shutdown."""

from __future__ import annotations

import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import Span, Status, StatusCode


class ObservabilityManager:
    """Manages OpenTelemetry TracerProvider, MeterProvider, and metric counters."""

    def __init__(self, service_name: str = "vendor-risk-auditor") -> None:
        resource = Resource.create({"service.name": service_name})
        self._span_exporter = InMemorySpanExporter()
        self._tracer_provider = TracerProvider(resource=resource)
        self._tracer_provider.add_span_processor(SimpleSpanProcessor(self._span_exporter))

        self._metric_reader = InMemoryMetricReader()
        self._meter_provider = MeterProvider(
            resource=resource,
            metric_readers=[self._metric_reader],
        )

        self._tracer = self._tracer_provider.get_tracer(service_name)
        self._meter = self._meter_provider.get_meter(service_name)

        self._packets_processed = self._meter.create_counter(
            name="tprm.packets.processed",
            description="Total vendor security packets processed",
        )
        self._quarantined = self._meter.create_counter(
            name="tprm.plans.quarantined",
            description="Total vendor onboardings or plans quarantined",
        )
        self._high_risk_remediations = self._meter.create_counter(
            name="tprm.remediations.high_risk",
            description="Total Risk >= 4 remediations recorded",
        )
        self._ledger_integrity_failures = self._meter.create_counter(
            name="tprm.ledger.integrity_failures",
            description="Total decision_ledger chain verification failures",
        )
        self._operation_latency_ms = self._meter.create_histogram(
            name="tprm.operation.latency_ms",
            unit="ms",
            description="Operation latency in milliseconds",
        )
        self._is_shutdown = False

    @property
    def tracer_provider(self) -> TracerProvider:
        """Return underlying OpenTelemetry TracerProvider."""
        return self._tracer_provider

    @property
    def meter_provider(self) -> MeterProvider:
        """Return underlying OpenTelemetry MeterProvider."""
        return self._meter_provider

    @property
    def is_shutdown(self) -> bool:
        """Return True if providers have been shut down."""
        return self._is_shutdown

    def get_finished_spans(self) -> tuple[Any, ...]:
        """Return finished in-memory spans for diagnostics and verification."""
        return tuple(self._span_exporter.get_finished_spans())

    @contextmanager
    def trace_span(
        self,
        name: str,
        attributes: Mapping[str, str | int | float | bool] | None = None,
    ) -> Iterator[Span]:
        """Execute a traced operation span and record latency histogram."""
        start = time.perf_counter()
        with self._tracer.start_as_current_span(name) as span:
            if attributes:
                for key, value in attributes.items():
                    span.set_attribute(key, value)
            try:
                yield span
            except Exception as exc:
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, str(exc)))
                raise
            finally:
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                self._operation_latency_ms.record(elapsed_ms, {"operation": name})

    def record_packet_processed(
        self,
        *,
        tenant_id: str,
        risk_score: int,
        quarantined: bool,
    ) -> None:
        """Increment packet, quarantine, and high-risk remediation counters."""
        attrs: dict[str, str | int] = {"tenant_id": tenant_id, "risk_score": risk_score}
        self._packets_processed.add(1, attrs)
        if quarantined:
            self._quarantined.add(1, attrs)
        if risk_score >= 4:
            self._high_risk_remediations.add(1, attrs)

    def record_ledger_integrity_failure(self, *, reason: str) -> None:
        """Increment critical ledger integrity failure counter."""
        self._ledger_integrity_failures.add(1, {"reason": reason})

    def shutdown(self) -> None:
        """Explicitly shut down TracerProvider and MeterProvider to prevent leaks."""
        if self._is_shutdown:
            return
        self._is_shutdown = True
        self._tracer_provider.shutdown()
        self._meter_provider.shutdown()
