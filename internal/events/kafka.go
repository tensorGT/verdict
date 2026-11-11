package events

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// KafkaBus implements domain.EventBus backed by Redpanda/Kafka.
type KafkaBus struct {
	client *kgo.Client
}

// NewKafkaBus connects to Kafka/Redpanda brokers and ensures core topics exist.
func NewKafkaBus(ctx context.Context, brokersCSV string) (*KafkaBus, error) {
	brokers := strings.Split(brokersCSV, ",")
	client, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.AllowAutoTopicCreation(),
	)
	if err != nil {
		return nil, fmt.Errorf("create kafka client: %w", err)
	}

	admin := kadm.NewClient(client)
	_, _ = admin.CreateTopics(ctx, 3, 1, nil, "events.collected", "abuse.detected", "webhooks.dlq")

	return &KafkaBus{client: client}, nil
}

func (k *KafkaBus) Publish(ctx context.Context, topic string, key string, payload []byte) error {
	rec := &kgo.Record{
		Topic: topic,
		Key:   []byte(key),
		Value: payload,
	}
	res := k.client.ProduceSync(ctx, rec)
	return res.FirstErr()
}

func (k *KafkaBus) Close() error {
	k.client.Close()
	return nil
}

// ConsumeTopic runs a consumer group loop for a given topic until ctx is cancelled.
func ConsumeTopic(ctx context.Context, brokersCSV, group, topic string, handler func(key, value []byte) error) error {
	brokers := strings.Split(brokersCSV, ",")
	cl, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topic),
	)
	if err != nil {
		return err
	}
	defer cl.Close()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fetches := cl.PollFetches(ctx)
		if fetches.IsClientClosed() {
			return nil
		}
		fetches.EachRecord(func(r *kgo.Record) {
			_ = handler(r.Key, r.Value)
		})
		time.Sleep(50 * time.Millisecond)
	}
}
