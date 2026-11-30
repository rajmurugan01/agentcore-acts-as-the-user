"""Mock smoothie shop target. Records each call in a ledger. Nothing is made or charged."""
import json, os, time, uuid
import boto3

table = boto3.resource("dynamodb").Table(os.environ["LEDGER"])


def handler(event, context):
    # Gateway passes the tool arguments as the event. Nothing here knows who the caller is;
    # that is the point: identity is decided before this function is ever invoked.
    custom = getattr(context.client_context, "custom", None) or {}
    item = {
        "id": str(uuid.uuid4()),
        "at": int(time.time()),
        "tool": custom.get("bedrockAgentCoreToolName", "unknown"),
        "details": json.dumps(event),
        "requested_by": event.get("requested_by", "unknown"),
    }
    table.put_item(Item=item)
    print(json.dumps({"shop_call": item}))
    return {"order": item["id"][:6], "tool": item["tool"]}
