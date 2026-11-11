package storage

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// S3Archiver stores gzip-compressed, SHA-256 deduplicated raw telemetry snapshots in SeaweedFS/S3.
type S3Archiver struct {
	client *minio.Client
	bucket string
}

// NewS3Archiver connects to an S3-compatible endpoint and ensures the archive bucket exists.
func NewS3Archiver(ctx context.Context, endpoint, accessKey, secretKey, bucket string) (*S3Archiver, error) {
	cl, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: false,
	})
	if err != nil {
		return nil, fmt.Errorf("create s3 client: %w", err)
	}
	exists, err := cl.BucketExists(ctx, bucket)
	if err == nil && !exists {
		_ = cl.MakeBucket(ctx, bucket, minio.MakeBucketOptions{})
	}
	return &S3Archiver{client: cl, bucket: bucket}, nil
}

// ArchiveTelemetry compresses and stores raw JSON telemetry, deduplicated by SHA-256.
func (s *S3Archiver) ArchiveTelemetry(ctx context.Context, rawJSON []byte) (string, error) {
	sum := sha256.Sum256(rawJSON)
	hashHex := hex.EncodeToString(sum[:])
	objectKey := fmt.Sprintf("telemetry/%s/%s.json.gz", hashHex[:2], hashHex)

	if _, err := s.client.StatObject(ctx, s.bucket, objectKey, minio.StatObjectOptions{}); err == nil {
		return objectKey, nil
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(rawJSON); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}

	_, err := s.client.PutObject(ctx, s.bucket, objectKey, &buf, int64(buf.Len()), minio.PutObjectOptions{
		ContentType:     "application/gzip",
		ContentEncoding: "gzip",
	})
	if err != nil {
		return "", err
	}
	return objectKey, nil
}
