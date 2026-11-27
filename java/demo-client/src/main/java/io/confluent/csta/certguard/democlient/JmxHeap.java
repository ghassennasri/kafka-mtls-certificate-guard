package io.confluent.csta.certguard.democlient;

import javax.management.MBeanServerConnection;
import javax.management.ObjectName;
import javax.management.openmbean.CompositeData;
import javax.management.remote.JMXConnector;
import javax.management.remote.JMXConnectorFactory;
import javax.management.remote.JMXServiceURL;
import java.util.Map;

/**
 * Reads a broker JVM's heap over JMX ({@code --gc} first runs a full GC, so the value is the live heap). Used by the
 * overhead measurements of the observation-only examples; works with JRE-only images that have no jcmd.
 */
final class JmxHeap {
    static int run(Map<String, String> a, Map<String, Object> out) throws Exception {
        String host = DemoClient.required(a, "host");
        String port = a.getOrDefault("port", "9999");
        JMXServiceURL url = new JMXServiceURL("service:jmx:rmi:///jndi/rmi://" + host + ":" + port + "/jmxrmi");
        try (JMXConnector c = JMXConnectorFactory.connect(url)) {
            MBeanServerConnection m = c.getMBeanServerConnection();
            ObjectName memory = new ObjectName("java.lang:type=Memory");
            if (a.containsKey("gc")) m.invoke(memory, "gc", null, null);
            CompositeData heap = (CompositeData) m.getAttribute(memory, "HeapMemoryUsage");
            out.put("heapUsedBytes", heap.get("used"));
            out.put("heapCommittedBytes", heap.get("committed"));
            out.put("heapMaxBytes", heap.get("max"));
            ObjectName obs = new ObjectName("io.confluent.csta.certguard.observability:type=CertificateObservability");
            if (m.isRegistered(obs)) {
                for (String attr : new String[]{"Emitted", "Dropped", "Exported", "ExportDropped", "PrincipalEvents", "ValidationSucceeded", "ValidationFailed"})
                    out.put("observability" + attr, m.getAttribute(obs, attr));
            }
        }
        return 0;
    }
}
