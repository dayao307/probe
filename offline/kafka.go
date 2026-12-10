// author : devin_ai

package main

/*
#cgo pkg-config: rdkafka
#include <stdint.h>
#include <stdlib.h>
#include <librdkafka/rdkafka.h>

static rd_kafka_t *new_producer(rd_kafka_conf_t *conf) {
    rd_kafka_conf_set_events(conf, RD_KAFKA_EVENT_DR);
    return rd_kafka_new(RD_KAFKA_PRODUCER, conf, NULL, 0);
}

static rd_kafka_resp_err_t produce_alert(rd_kafka_topic_t *topic, const void *key,
                                       size_t key_size, void *value, size_t value_size,
                                       uintptr_t sequence) {
    return rd_kafka_produce(topic, RD_KAFKA_PARTITION_UA, RD_KAFKA_MSG_F_COPY,
                            value, value_size, key, key_size, (void *)sequence) == 0
           ? RD_KAFKA_RESP_ERR_NO_ERROR : rd_kafka_last_error();
}

static int delivery_status(rd_kafka_queue_t *queue, uintptr_t sequence, rd_kafka_resp_err_t *status) {
    rd_kafka_event_t *event = rd_kafka_queue_poll(queue, 50);
    if (!event)
        return 0;
    int found = 0;
    const rd_kafka_message_t *m;
    if (rd_kafka_event_type(event) == RD_KAFKA_EVENT_DR) {
        while ((m = rd_kafka_event_message_next(event)) != NULL) {
            if ((uintptr_t)m->_private == sequence) {
                *status = m->err;
                found = 1;
                break;
            }
        }
    }
    rd_kafka_event_destroy(event);
    return found;
}
*/
import "C"

import (
	"context"
	"fmt"
	"os"
	"unsafe"
)

// kafkaProducer 等待单条投递回执 / Waits for each Kafka delivery acknowledgement.
type kafkaProducer struct {
	client   *C.rd_kafka_t
	topic    *C.rd_kafka_topic_t
	queue    *C.rd_kafka_queue_t
	sequence C.uintptr_t
}

func newKafkaProducer(brokers, topic string) (*kafkaProducer, error) {
	conf := C.rd_kafka_conf_new()
	settings := map[string]string{
		"bootstrap.servers":  brokers,
		"enable.idempotence": "true",
		"message.timeout.ms": "30000",
	}
	for k, env := range map[string]string{
		"security.protocol": "PROBE_KAFKA_SECURITY_PROTOCOL",
		"ssl.ca.location":   "PROBE_KAFKA_CA_FILE",
		"sasl.mechanism":    "PROBE_KAFKA_SASL_MECHANISM",
		"sasl.username":     "PROBE_KAFKA_SASL_USERNAME",
		"sasl.password":     "PROBE_KAFKA_SASL_PASSWORD",
	} {
		if v := os.Getenv(env); v != "" {
			settings[k] = v
		}
	}
	for key, value := range settings {
		k, v := C.CString(key), C.CString(value)
		rc := C.rd_kafka_conf_set(conf, k, v, nil, 0)
		C.free(unsafe.Pointer(k))
		C.free(unsafe.Pointer(v))
		if rc != C.RD_KAFKA_CONF_OK {
			C.rd_kafka_conf_destroy(conf)
			return nil, fmt.Errorf("invalid Kafka configuration for %s", key)
		}
	}
	client := C.new_producer(conf)
	if client == nil {
		C.rd_kafka_conf_destroy(conf)
		return nil, fmt.Errorf("create Kafka producer")
	}
	name := C.CString(topic)
	t := C.rd_kafka_topic_new(client, name, nil)
	C.free(unsafe.Pointer(name))
	if t == nil {
		C.rd_kafka_destroy(client)
		return nil, fmt.Errorf("create Kafka topic handle")
	}
	return &kafkaProducer{client: client, topic: t, queue: C.rd_kafka_queue_get_main(client)}, nil
}

func (p *kafkaProducer) close() {
	C.rd_kafka_queue_destroy(p.queue)
	C.rd_kafka_topic_destroy(p.topic)
	C.rd_kafka_destroy(p.client)
}

func (p *kafkaProducer) publish(ctx context.Context, key string, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.sequence++
	rc := C.produce_alert(p.topic, unsafe.Pointer(unsafe.StringData(key)), C.size_t(len(key)),
		unsafe.Pointer(unsafe.SliceData(payload)), C.size_t(len(payload)), p.sequence)
	if rc != C.RD_KAFKA_RESP_ERR_NO_ERROR {
		return fmt.Errorf("enqueue Kafka message: %s", C.GoString(C.rd_kafka_err2str(rc)))
	}
	for ctx.Err() == nil {
		if C.delivery_status(p.queue, p.sequence, &rc) == 1 {
			if rc != C.RD_KAFKA_RESP_ERR_NO_ERROR {
				return fmt.Errorf("Kafka delivery: %s", C.GoString(C.rd_kafka_err2str(rc)))
			}
			return nil
		}
	}
	return ctx.Err()
}
