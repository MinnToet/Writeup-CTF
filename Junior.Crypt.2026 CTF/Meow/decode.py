lines = open("meow_rsa.meow", encoding="utf-8").read().splitlines()
counts = [line.count("Meow") for line in lines]

decoded = "".join(chr(counts[i + 1]) for i in range(0, len(counts) - 1, 3))
print(decoded)