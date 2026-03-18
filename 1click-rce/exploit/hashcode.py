import base64

def java_string_hashcode(s: str) -> int:
    h = 0
    # Java iterates UTF-16 *code units* (16-bit), not Unicode code points.
    data = s.encode('utf-16be')  # no BOM
    for i in range(0, len(data), 2):
        cu = (data[i] << 8) | data[i+1]  # unsigned 16-bit code unit
        h = (31 * h + cu) & 0xFFFFFFFF   # keep 32-bit overflow
    # Convert to signed 32-bit int (like Java's int)
    return h - 0x100000000 if h & 0x80000000 else h

def calc_hash(s: str) -> str:
	chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	h = java_string_hashcode(s) & 1023
	return chars[(h >> 5) & 31] + chars[h & 31]

def verify_hash(s: str) -> bool:
	return calc_hash(s[:8]) == s[8:]

def get_key(s: str) -> bytes:
	return base64.b32decode(s[:8])[2:]

if __name__ == "__main__":
	inp = input("Key: ")
	if len(inp) == 10:
		if verify_hash(inp):
			print("Ok!")
		else:
			print("Bad")
	elif len(inp) == 8:
		print("Full: ", inp + calc_hash(inp))
	else:
		print("Invalid len")