#!/bin/sh

dist="$1"
if [ -z "$dist" ]; then
	echo "usage: $0 DISTRIBUTION" >&2
	exit 1
fi

mkdir -p "downloads/$dist"
cd "downloads/$dist" || exit 1

perl -I../../util/lib ../../util/list_all_releases "$dist" | while read u; do
	f=$(basename "$u")
	if [ -e "$f" ]; then
		echo "skipping $f: already downloaded"
		continue
	fi
	curl -f -O "$u"
done

for f in *.gz; do
	tar -xzf "$f" || { echo "could not extract $f; continuing" >&2; continue; }
	d=$(tar -tzf "$f" | head -1 | cut -d/ -f1)
	[ -n "$d" ] && [ -d "$d" ] && chmod 755 "$d"
done
