import urllib.request
import re

url = 'https://upload.wikimedia.org/wikipedia/commons/8/80/World_map_-_low_resolution.svg'
req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0'})
try:
    svg_data = urllib.request.urlopen(req).read().decode('utf-8')
    paths = re.findall(r'<path[^>]*d="([^"]+)"[^>]*>', svg_data)
    
    # The wikimedia map uses a 1000x500 viewBox approx, which fits our 1000x480 perfectly.
    output = ""
    for p in paths:
        output += f'                <path d="{p}" fill="rgba(123,63,228,0.3)" stroke="rgba(123,63,228,0.6)" stroke-width="0.5" class="map-region"/>\n'
    
    with open('map_paths.txt', 'w', encoding='utf-8') as f:
        f.write(output)
    print(f"Success: extracted {len(paths)} paths")
except Exception as e:
    print(f"Error: {e}")
