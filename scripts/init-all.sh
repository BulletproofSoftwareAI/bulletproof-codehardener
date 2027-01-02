#!/bin/bash
# Code Hardener - Full initialization script
# Runs as the init container entrypoint

set -e

echo "========================================="
echo "Code Hardener - Initialization"
echo "========================================="

# The database schema is not handled here: the `migrate` service
# (scripts/migrate.sh) has finished before this container starts.

# 1. Import n8n workflows (non-blocking)
echo ""
echo "--- Phase 1: n8n Workflow Import ---"
if [ -f "/app/scripts/init-n8n.sh" ]; then
    /bin/sh /app/scripts/init-n8n.sh || echo "n8n init had issues (non-fatal)"
else
    echo "n8n init script not found, skipping"
fi

# 2. Initialize DefectDojo (non-blocking)
echo ""
echo "--- Phase 2: DefectDojo Setup ---"
if [ -f "/app/scripts/init-defectdojo.sh" ]; then
    /bin/sh /app/scripts/init-defectdojo.sh || echo "DefectDojo init had issues (non-fatal)"
else
    echo "DefectDojo init script not found, skipping"
fi

echo ""
echo "========================================="
echo "Code Hardener initialization complete!"
echo ""
echo "Services:"
echo "  Backend API:    http://localhost:${BACKEND_PORT:-4000}"
echo "  Dashboard:      http://localhost:${DASHBOARD_PORT:-3001}"
echo "  n8n:            http://localhost:${N8N_PORT:-5678}"
echo "  DefectDojo:     http://localhost:${DEFECTDOJO_PORT:-8083}"
echo "  MCP SSE:        http://localhost:${BACKEND_PORT:-4000}/mcp/sse"
echo ""
echo "MCP stdio:  node backend/dist/mcp-server.js"
echo "========================================="
