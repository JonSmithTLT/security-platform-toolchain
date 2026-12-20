# images/rag-indexer/Dockerfile
# Derived RAG/search index generation.

ARG BASE_IMAGE=registry.internal/security-platform/spt-base:latest
FROM ${BASE_IMAGE}

LABEL org.opencontainers.image.description="SPT RAG indexer image"

USER root

COPY images/rag-indexer/rag-indexer.py /usr/local/lib/spt/rag-indexer.py
COPY images/rag-indexer/run-rag-indexer.sh /usr/local/bin/run-rag-indexer
COPY images/rag-indexer/search-documents.py /usr/local/bin/search-documents
RUN sed -i 's/\r$//' \
        /usr/local/lib/spt/rag-indexer.py \
        /usr/local/bin/search-documents \
        /usr/local/bin/run-rag-indexer \
    && chmod 0644 /usr/local/lib/spt/rag-indexer.py \
    && chmod 0755 /usr/local/bin/run-rag-indexer /usr/local/bin/search-documents

USER spt

ENV RAG_INPUT=/artifacts/results/intel-ingest/raw/chunks.jsonl \
    ARTIFACTS_DIR=/artifacts

CMD ["run-rag-indexer"]
