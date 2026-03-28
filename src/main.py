import zipfile
import re
from pathlib import Path
from typing import Optional
from cyclopts import App

app = App(help="Excel Tool: Unlock sheets or Extract Hashes for Hashcat")


@app.command
def unprotect(
    input_path: Path, output_path: Optional[Path] = None, workbook: bool = False
):
    """
    Instantly removes protection from a .xlsx file by deleting XML tags.
    """
    if not output_path:
        output_path = input_path.with_name(
            f"{input_path.stem}_unlocked{input_path.suffix}"
        )

    sheet_pattern = re.compile(r"<sheetProtection[^>]*/>")
    wb_pattern = re.compile(r"<workbookProtection[^>]*/>")

    try:
        with zipfile.ZipFile(input_path, "r") as zin:
            with zipfile.ZipFile(
                output_path, "w", compression=zipfile.ZIP_DEFLATED
            ) as zout:
                for item in zin.infolist():
                    buffer = zin.read(item.filename)

                    if (
                        "xl/worksheets/sheet" in item.filename
                        and item.filename.endswith(".xml")
                    ):
                        content = buffer.decode("utf-8")
                        new_content = sheet_pattern.sub("", content)
                        zout.writestr(item.filename, new_content.encode("utf-8"))
                        print(f"✅ Sheet unprotected: {item.filename}")

                    elif workbook and item.filename == "xl/workbook.xml":
                        content = buffer.decode("utf-8")
                        new_content = wb_pattern.sub("", content)
                        zout.writestr(item.filename, new_content.encode("utf-8"))
                        print("✅ Workbook structure unprotected")

                    else:
                        zout.writestr(item, buffer)

        print(f"\n🚀 Success! Unlocked file created: {output_path}")

    except Exception as e:
        print(f"❌ Error during unprotect: {e}")


@app.command
def extract(input_path: Path, save: bool = False):
    """
    Extracts internal protection hashes (Sheet/Workbook).
    """
    found_hashes = []

    with zipfile.ZipFile(input_path, "r") as zin:
        xml_files = [
            f
            for f in zin.namelist()
            if ("xl/worksheets/sheet" in f or f == "xl/workbook.xml")
            and f.endswith(".xml")
        ]

        for filename in xml_files:
            content = zin.read(filename).decode("utf-8", errors="ignore")

            if any(
                tag in content for tag in ["<sheetProtection", "<workbookProtection"]
            ):
                try:

                    def get_attr(attr_name):
                        # Regex to handle both 'algorithmName' and 'workbookAlgorithmName'
                        match = re.search(
                            rf'(?:workbook)?{attr_name}="([^"]+)"',
                            content,
                            re.IGNORECASE,
                        )
                        return match.group(1) if match else None

                    algo = get_attr("algorithmName")
                    if not algo:
                        continue

                    salt_b64 = get_attr("saltValue")
                    hash_b64 = get_attr("hashValue")
                    spin = get_attr("spinCount")

                    if not (salt_b64 and hash_b64 and spin):
                        continue

                    # --- HASHCAT COMPATIBLE FORMAT ---
                    match algo.upper():
                        case "SHA-512":
                            # Keep salt/hash in Base64 (as stored in XML).
                            hashcat_str = f"$office$2016$0${spin}${salt_b64}${hash_b64}"
                            mode = "Mode 25300"
                        case _:
                            print(f"⚠️ Unsupported algo '{algo}' in {filename}")
                            continue

                    print(f"[+] {filename} -> {mode}")
                    found_hashes.append(hashcat_str)

                except AttributeError:
                    continue

    if found_hashes:
        final_output = "\n".join(found_hashes)
        print("\n--- HASH(S) FOR HASHCAT ---")
        print(final_output)

        if save:
            out_file = input_path.with_suffix(".hash.txt")
            out_file.write_text(final_output)
            print(f"\n💾 Saved to: {out_file}")
    else:
        print("❌ No password-protected XML elements found.")


if __name__ == "__main__":
    app()
