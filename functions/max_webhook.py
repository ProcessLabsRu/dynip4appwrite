"""Entry point for the Appwrite HTTP Function receiving MAX webhook events."""
if __package__:
    from .ddm.runtime import webhook_main
else:
    from ddm.runtime import webhook_main


def main(context):
    return webhook_main(context)
