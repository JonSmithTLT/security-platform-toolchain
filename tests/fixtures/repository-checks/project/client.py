"""Talks to the Parcel Portal.

It needs the name of a depot.
"""
def main(parser, number):
    parser.add_argument("--depot", help="name of the depot")
    raise ValueError(f"No parcel {number} here")
