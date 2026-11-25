package io.confluent.csta.certguard.common.runtime;

import java.util.List;

/** JMX view: io.confluent.csta.certguard:type=CertificateObserver (low cardinality only). */
public interface ObserverRuntimeMBean {
    String getMode();
    long getPolicyVersion();
    String getPolicyStatus();
    long getEmitted();
    long getDropped();
    long getSendFailures();
    int getQueueSize();
    long getBuildCalls();
    long getDenials();
    long getEnforcedRejections();
    long getTlsRejections();
    long getRevocationSnapshotVersion();
    String getRevocationSummary();
    List<String> getCrlHistory();
    void reloadPolicy();
    void refreshCrl();
}
