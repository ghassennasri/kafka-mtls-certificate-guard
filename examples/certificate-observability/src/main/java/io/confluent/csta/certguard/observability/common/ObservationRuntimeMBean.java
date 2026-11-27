package io.confluent.csta.certguard.observability.common;

/** JMX view of the observation pipeline: {@code io.confluent.csta.certguard.observability:type=CertificateObservability}. */
public interface ObservationRuntimeMBean {
    long getQueueSize();
    long getEmitted();
    long getDropped();
    long getExported();
    long getExportFailures();
    long getExportDropped();
    long getPrincipalEvents();
    long getValidationSucceeded();
    long getValidationFailed();
    long getFailuresRateLimited();
    long getObservationErrors();
}
