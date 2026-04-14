import fitz  # PyMuPDF
import os
import glob

pdf_dir = r"c:\Users\akuma\Downloads\app\pdf content"
out_dir = r"c:\Users\akuma\Downloads\app\pdf_text"

if not os.path.exists(out_dir):
    os.makedirs(out_dir)

pdf_files = glob.glob(os.path.join(pdf_dir, "*.pdf"))

for pdf_file in pdf_files:
    try:
        doc = fitz.open(pdf_file)
        text = ""
        for page in doc:
            text += page.get_text()
        
        base_name = os.path.basename(pdf_file)
        text_file = os.path.join(out_dir, base_name + ".txt")
        with open(text_file, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"Extracted text from {base_name}")
    except Exception as e:
        print(f"Failed to extract {pdf_file}: {e}")
