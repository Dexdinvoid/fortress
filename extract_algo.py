import re

def extract_between(text, start_pattern):
    # Just a simple hack to grab a chunk of text after a keyword
    lines = text.split('\n')
    output = []
    capture = False
    for line in lines:
        if re.search(start_pattern, line, re.IGNORECASE):
            capture = True
        if capture:
            output.append(line)
            if len(output) > 30: # capture 30 lines max
                break
    return "\n".join(output)

with open(r"c:\Users\akuma\Downloads\app\pdf_text\nistspecialpublication800-38d.pdf.txt", "r", encoding="utf-8") as f:
    text1 = f.read()
with open(r"c:\Users\akuma\Downloads\app\pdf_text\2310.08403v2.pdf.txt", "r", encoding="utf-8") as f:
    text2 = f.read()

print("--- NIST Algo 4 ---")
print(extract_between(text1, r"Algorithm 4:"))
print("--- Vault Algo 1 ---")
print(extract_between(text2, r"Algorithm 1 On-chain smart contracts"))
print("--- Vault Algo 2 ---")
print(extract_between(text2, r"Algorithm 2 Client operations"))
print("--- Vault Algo 3 ---")
print(extract_between(text2, r"Algorithm 3 Node routine"))
