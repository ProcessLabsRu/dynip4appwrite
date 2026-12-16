"""Entry point for the private scheduled Appwrite Function."""
if __package__:
    from .ddm.runtime import cycle_main
else:
    from ddm.runtime import cycle_main


def main(context):
    return cycle_main(context)
