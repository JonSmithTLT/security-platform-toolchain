"""Print a C program with one enum of 5,000 members and 3,000 enums of 10 members."""
print("enum big_one {")
print(",".join(f"BIG_{i:04d}={i * 3}" for i in range(5000)))
print("};\nenum big_one g_big;")
for e in range(3000):
    print(f"enum many_{e:04d} {{" + ",".join(f"MANY_{e:04d}_{i}={e * 10 + i}" for i in range(10)) + "};")
print("struct holder {")
for e in range(3000):
    print(f" enum many_{e:04d} m{e};")
print("};\nstruct holder g_holder;\nint main(void){return g_holder.m5==MANY_0005_3 && g_big==BIG_0007;}")
