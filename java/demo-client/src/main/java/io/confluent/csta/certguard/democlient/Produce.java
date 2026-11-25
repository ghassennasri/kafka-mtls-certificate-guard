package io.confluent.csta.certguard.democlient;

import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.KafkaException;
import org.apache.kafka.common.errors.ApiException;
import org.apache.kafka.common.serialization.StringSerializer;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

/**
 * Produces a few messages with the client properties of one identity. The Kafka error class tells which layer
 * refused the write:
 * <ul>
 *   <li>{@code SslAuthenticationException}: the TLS handshake failed;</li>
 *   <li>{@code TopicAuthorizationException}: authenticated, but the ACLs deny the write;</li>
 *   <li>{@code TimeoutException}: no usable connection, for example because the broker closes the connection right
 *       after the handshake (the client only sees disconnections and keeps retrying).</li>
 * </ul>
 */
final class Produce {

    static int run(Map<String, String> a, Map<String, Object> out) throws Exception {
        String topic = DemoClient.required(a, "topic");
        int count = Integer.parseInt(a.getOrDefault("count", "1"));
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(Path.of(DemoClient.required(a, "props")))) { props.load(in); }
        props.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, DemoClient.required(a, "bootstrap"));
        props.put(ProducerConfig.CLIENT_ID_CONFIG, "certguard-demo-client");
        props.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        props.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        props.put(ProducerConfig.ACKS_CONFIG, "all");
        props.put(ProducerConfig.MAX_BLOCK_MS_CONFIG, a.getOrDefault("max-block-ms", "8000"));

        int sent = 0;
        try (KafkaProducer<String, String> producer = new KafkaProducer<>(props)) {
            for (int i = 0; i < count; i++) {
                producer.send(new ProducerRecord<>(topic, "key-" + i, "certguard demo message " + i)).get(30, TimeUnit.SECONDS);
                sent++;
            }
            out.put("outcome", "OK");
        } catch (Exception e) {
            out.put("outcome", "FAILED");
            out.put("error", classify(e));
        }
        out.put("sent", sent);
        return sent == count ? 0 : 1;
    }

    /** The Kafka exception behind ExecutionException / KafkaException wrappers. */
    private static Map<String, String> classify(Throwable e) {
        Throwable t = e;
        while (t.getCause() != null && (t instanceof ExecutionException || (t instanceof KafkaException && !(t instanceof ApiException))))
            t = t.getCause();
        Map<String, String> m = new LinkedHashMap<>();
        m.put("class", t.getClass().getName());
        m.put("message", String.valueOf(t.getMessage()));
        m.put("rootCause", DemoClient.rootCause(t));
        return m;
    }
}
