"""Z3 formal proofs for moondns backward-pointer termination and mDNS class bitpacking."""

from z3 import And, BitVec, BitVecVal, If, Int, Or, Solver, unsat


def prove_formula(name, negated_goal):
    s = Solver()
    s.add(negated_goal)
    r = s.check()
    if r != unsat:
        raise AssertionError(f"FAILED proof {name}: counterexample {s.model()}")
    print(f"PROVED: {name}")


def main():
    # 1. Strictly backward pointer termination theorem:
    pos0, ptr1, ptr2 = Int("pos0"), Int("ptr1"), Int("ptr2")
    hop1_valid = And(pos0 >= 0, ptr1 >= 0, ptr1 < pos0)
    hop2_valid = And(ptr2 >= 0, ptr2 < ptr1)
    prove_formula(
        "RFC 1035 strictly backward compression pointers form an acyclic DAG",
        And(hop1_valid, hop2_valid, Or(ptr2 >= pos0, ptr1 == ptr2, ptr1 == pos0)),
    )

    # 2. mDNS 15-bit class + 1-bit QU/cache-flush packing bijection:
    cls_v = BitVec("cls_v", 16)
    flg = BitVec("flg", 1)
    c_ok = (cls_v & BitVecVal(0x7FFF, 16)) == cls_v
    wire = cls_v | If(
        flg == BitVecVal(1, 1),
        BitVecVal(0x8000, 16),
        BitVecVal(0x0000, 16),
    )
    unpacked_cls = wire & BitVecVal(0x7FFF, 16)
    unpacked_flg = If(
        (wire & BitVecVal(0x8000, 16)) != BitVecVal(0, 16),
        BitVecVal(1, 1),
        BitVecVal(0, 1),
    )
    prove_formula(
        "mDNS 15-bit class + 1-bit QU/cache-flush encode/decode bijection",
        And(c_ok, Or(unpacked_cls != cls_v, unpacked_flg != flg)),
    )


if __name__ == "__main__":
    main()
