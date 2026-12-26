#!/bin/sh
# Print this server's asset_id (= the cloud's instance id, the same id gourd
# discovers via the cloud API). Tries each cloud's metadata service.
set -u

# AWS (IMDSv2)
token=$(curl -sf -m 2 -X PUT http://169.254.169.254/latest/api/token \
  -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null) || token=""
if [ -n "$token" ]; then
  id=$(curl -sf -m 2 -H "X-aws-ec2-metadata-token: $token" \
    http://169.254.169.254/latest/meta-data/instance-id 2>/dev/null) && [ -n "$id" ] && { echo "$id"; exit 0; }
fi

# Google Cloud Compute Engine: the numeric instance id (gourd's asset id for GCE servers).
# The metadata server answers only with the Metadata-Flavor header, so this cannot match elsewhere.
id=$(curl -sf -m 2 -H 'Metadata-Flavor: Google' \
  http://169.254.169.254/computeMetadata/v1/instance/id 2>/dev/null) \
  && [ -n "$id" ] && { echo "$id"; exit 0; }

# Clouds with OpenStack-compatible metadata: server uuid
id=$(curl -sf -m 2 http://169.254.169.254/openstack/latest/meta_data.json 2>/dev/null \
  | sed -n 's/.*"uuid"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p') && [ -n "$id" ] && { echo "$id"; exit 0; }

# A cloud whose metadata service has an address of its own
id=$(curl -sf -m 2 http://100.100.100.200/latest/meta-data/instance-id 2>/dev/null) \
  && [ -n "$id" ] && { echo "$id"; exit 0; }

echo "cannot detect asset_id; pass --asset-id to install.sh" >&2
exit 1
