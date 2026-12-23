# Copyright 2026 Florent Carli
# SPDX-License-Identifier: Apache-2.0

"""Publish a GOOSE control block taken from an SCL file, and send a trip after a few seconds.

    sudo python examples/goose_trip.py eth1 IED01.cid gcbTrip 02:00:00:00:00:01 [--after 3] [--trip REFERENCE]

The members have the types of the SCL's DataTypeTemplates and its initial values. The trip sets one
BOOLEAN attribute of the data set TRUE: the first one, or REFERENCE (IED01LD0/PTRC1.Tr.general[ST]).
"""

import argparse
import time

from open61850 import scl
from open61850.data import BoolData
from open61850.goose_publisher import GoosePublisher
from open61850.mms import ObjectName
from open61850.server import IedModel


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("iface")
    parser.add_argument("scl_file")
    parser.add_argument("gocb", help="GSEControl name")
    parser.add_argument("src_mac")
    parser.add_argument("--after", type=float, default=3.0, help="seconds before the trip")
    parser.add_argument("--trip", metavar="REFERENCE", help="the attribute set TRUE (default: the first BOOLEAN)")
    args = parser.parse_args()

    ied = next(i for i in scl.load_ieds(args.scl_file) if any(g.name == args.gocb for g in i.goose_controls))
    block = next(g for g in ied.goose_controls if g.name == args.gocb)
    model = IedModel.from_scl(args.scl_file, ied.name)
    members = model.data_sets[ObjectName(f"LLN0${block.dat_set}", block.domain)]
    trip = args.trip
    if trip is None:
        booleans = [f"{member.domain}/{leaf.item}" for member in members for leaf in model.node(member).leaves()
                    if isinstance(leaf.data(), BoolData)]
        if not booleans:
            parser.error(f"no BOOLEAN in {block.dat_set}")
        trip = booleans[0]
    values = [model.get(member) for member in members]
    with GoosePublisher(args.iface, block.goose_control(args.src_mac), values) as publisher:
        publisher.start()
        print(f"publishing {block.gocb_ref}, {len(values)} members")
        time.sleep(args.after)
        model.set(trip, True)
        publisher.publish([model.get(member) for member in members])
        print(f"trip sent ({trip})")
        time.sleep(2)


if __name__ == "__main__":
    main()
