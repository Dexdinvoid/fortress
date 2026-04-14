import os
import glob
import re

out_dir = r"c:\Users\akuma\Downloads\app\pdf_text"
txt_files = glob.glob(os.path.join(out_dir, "*.txt"))

keywords = ["flowchart", "algorithm", "architecture", "methodology", "sequence"]

with open("summary_extract.txt", "w", encoding="utf-8") as out:
    for txt_file in txt_files:
        filename = os.path.basename(txt_file)
        with open(txt_file, "r", encoding="utf-8") as f:
            text = f.read()
            
        paragraphs = text.split("\n\n")
        out.write(f"--- {filename} ---\n")
        for p in paragraphs:
            if any(k in p.lower() for k in keywords):
                out.write(p.strip().replace('\n', ' ') + "\n\n")
