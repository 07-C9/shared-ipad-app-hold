# ABOUTME: The release job's send history table (one row per held iPad: sends for its current enrollment; one
# ABOUTME: notified#<id> mark per iPad emailed as needing a person), on the app key (key.tf). Jamf stays the record.

# Items are written by the release job only (history.py DynamoHistory). Send rows expire 7 days after their last
# write and needs-a-person marks 90 days (TTL attribute "expires"). Billed on demand, so an idle table costs its
# storage only. Point-in-time recovery, deletion protection and prevent_destroy are on.
resource "aws_dynamodb_table" "history" {
  name         = "${local.release_name}-history"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "device_id"

  attribute {
    name = "device_id"
    type = "S"
  }

  ttl {
    attribute_name = "expires"
    enabled        = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.app.arn
  }

  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = true

  lifecycle {
    prevent_destroy = true
  }
}
