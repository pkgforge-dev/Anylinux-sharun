/*
 * shrink-icu - shrink libicudata.so with no external tools.
 *
 * Reads the ELF, extracts and filters the embedded ICU data package,
 * rebuilds the package itself, then emits a minimal ELF shared object
 * exporting the original icudtNN_dat symbol and Soname.
 *
 * The shrinking approach and the ICU item keep rules are based on
 * KuickShare's build/appimage/shrink_icu_data.py:
 *   https://github.com/the-beper/KuickShare
 * Credit to the KuickShare project (GPL-3.0) for that work.
 *
 * Build: cc -O2 -Wall -Wextra -o shrink-icu shrink-icu.c
 * Usage: shrink-icu INPUT_SO OUTPUT_SO [LANG ...]
 *        LANGS="en it nl tr" shrink-icu INPUT_SO OUTPUT_SO
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define SHF_WRITE 1
#define SHF_ALLOC 2
#define SHT_NULL 0
#define SHT_PROGBITS 1
#define SHT_STRTAB 3
#define SHT_HASH 5
#define SHT_DYNAMIC 6
#define SHT_DYNSYM 11
#define PT_LOAD 1
#define PT_DYNAMIC 2
#define PT_GNU_STACK 0x6474e551
#define PF_X 1
#define PF_W 2
#define PF_R 4
#define DT_NULL 0
#define DT_HASH 4
#define DT_STRTAB 5
#define DT_SYMTAB 6
#define DT_STRSZ 10
#define DT_SYMENT 11
#define DT_SONAME 14

static void die(const char *msg)
{
	fprintf(stderr, "shrink-icu: %s\n", msg);
	exit(1);
}

static uint16_t rd16(const uint8_t *p, int le)
{
	return le ? (uint16_t)(p[0] | (p[1] << 8))
		  : (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t rd32(const uint8_t *p, int le)
{
	if (le)
		return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
		       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd64(const uint8_t *p, int le)
{
	if (le)
		return (uint64_t)rd32(p, 1) | ((uint64_t)rd32(p + 4, 1) << 32);
	return ((uint64_t)rd32(p, 0) << 32) | (uint64_t)rd32(p + 4, 0);
}

static void wr16(uint8_t *p, uint16_t v, int le)
{
	if (le) {
		p[0] = (uint8_t)v;
		p[1] = (uint8_t)(v >> 8);
	} else {
		p[0] = (uint8_t)(v >> 8);
		p[1] = (uint8_t)v;
	}
}

static void wr32(uint8_t *p, uint32_t v, int le)
{
	if (le) {
		p[0] = (uint8_t)v;
		p[1] = (uint8_t)(v >> 8);
		p[2] = (uint8_t)(v >> 16);
		p[3] = (uint8_t)(v >> 24);
	} else {
		p[0] = (uint8_t)(v >> 24);
		p[1] = (uint8_t)(v >> 16);
		p[2] = (uint8_t)(v >> 8);
		p[3] = (uint8_t)v;
	}
}

static void wr64(uint8_t *p, uint64_t v, int le)
{
	if (le) {
		wr32(p, (uint32_t)v, 1);
		wr32(p + 4, (uint32_t)(v >> 32), 1);
	} else {
		wr32(p, (uint32_t)(v >> 32), 0);
		wr32(p + 4, (uint32_t)v, 0);
	}
}

static size_t align_up(size_t v, size_t a)
{
	return (v + a - 1) & ~(a - 1);
}

static uint8_t *read_file(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	if (!f) {
		fprintf(stderr, "shrink-icu: %s: %s\n", path,
			strerror(errno));
		exit(1);
	}
	if (fseek(f, 0, SEEK_END) != 0)
		die("fseek failed");
	long n = ftell(f);
	if (n < 0)
		die("ftell failed");
	rewind(f);
	uint8_t *buf = malloc((size_t)n + 1);
	if (!buf)
		die("out of memory");
	if (fread(buf, 1, (size_t)n, f) != (size_t)n)
		die("read failed");
	fclose(f);
	buf[n] = 0;
	*len = (size_t)n;
	return buf;
}

static void write_file(const char *path, const void *buf, size_t len,
		       mode_t mode)
{
	FILE *f = fopen(path, "wb");
	if (!f) {
		fprintf(stderr, "shrink-icu: %s: %s\n", path, strerror(errno));
		exit(1);
	}
	if (len && fwrite(buf, 1, len, f) != len)
		die("write failed");
	if (fclose(f) != 0)
		die("close failed");
	chmod(path, mode & 0777);
}

struct section {
	uint32_t name;
	uint32_t type;
	uint64_t addr;
	uint64_t offset;
	uint64_t size;
	uint32_t link;
	uint64_t entsize;
};

static int ends_with(const char *s, const char *suffix)
{
	size_t a = strlen(s), b = strlen(suffix);
	return a >= b && !strcmp(s + a - b, suffix);
}

static int starts_with(const char *s, const char *prefix)
{
	return strncmp(s, prefix, strlen(prefix)) == 0;
}

static char **langs;
static int nlangs;

static void add_langs(char *list)
{
	char *save = NULL;
	for (char *p = strtok_r(list, " \t\r\n", &save); p;
	     p = strtok_r(NULL, " \t\r\n", &save)) {
		char *u = strchr(p, '_'); /* pt_BR -> pt */
		if (u)
			*u = 0;
		langs = realloc(langs, (size_t)(nlangs + 1) * sizeof *langs);
		if (!langs)
			die("out of memory");
		langs[nlangs] = strdup(p);
		if (!langs[nlangs])
			die("out of memory");
		nlangs++;
	}
}

static int lang_matches(const char *stem, size_t len)
{
	size_t n = 0;
	while (n < len && stem[n] != '_')
		n++;
	for (int i = 0; i < nlangs; i++) {
		if (strlen(langs[i]) == n && !strncmp(langs[i], stem, n))
			return 1;
	}
	return 0;
}

static int keep_item(const char *item)
{
	static const char *const always[] = {
		"metaZones.res", "timezoneTypes.res",
		"zoneinfo64.res", "cnvalias.icu"
	};
	for (size_t i = 0; i < sizeof always / sizeof always[0]; i++)
		if (!strcmp(item, always[i]))
			return 1;
	if (ends_with(item, ".nrm") || starts_with(item, "coll/"))
		return 1;

	const char *name = item;
	if (strchr(item, '/')) {
		if (!starts_with(item, "zone/"))
			return 0;
		name = item + 5;
		if (strchr(name, '/'))
			return 0;
	}
	if (!ends_with(name, ".res"))
		return 0;
	size_t len = strlen(name) - 4;
	if ((len == 4 && (!strncmp(name, "root", 4) ||
			  !strncmp(name, "pool", 4))) ||
	    (len == 9 && !strncmp(name, "res_index", 9)))
		return 1;
	return lang_matches(name, len);
}

struct item {
	const char *name; /* full name, including the package prefix */
	const uint8_t *data;
	size_t len;
	size_t out_len;
};

static int cmp_item(const void *a, const void *b)
{
	return strcmp(((const struct item *)a)->name,
		      ((const struct item *)b)->name);
}

/* Parse a CmnD ICU .dat package, keeping the selected items. */
static void filter_icu_dat(const uint8_t *blob, size_t blob_len, int le,
			  struct item **out_items, size_t *out_n)
{
	if (blob_len < 24 || blob[2] != 0xda || blob[3] != 0x27)
		die("not an ICU data package");
	if (blob[8] != (uint8_t)(le ? 0 : 1) || blob[9] != 0)
		die("ICU data endianness or charset differs from ELF");
	if (blob[12] != 'C' || blob[13] != 'm' || blob[14] != 'n' ||
	    blob[15] != 'D' || blob[16] != 1)
		die("unsupported ICU data format");
	size_t header_size = rd16(blob, le);
	if (header_size < 24 || header_size > blob_len ||
	    (header_size & 15) != 0)
		die("bad ICU data header size");
	if (blob_len - header_size < 4)
		die("truncated ICU package");
	uint32_t count = rd32(blob + header_size, le);
	if (count == 0 || count > (blob_len - header_size - 4) / 8)
		die("bad ICU item count");
	size_t entries_off = header_size + 4;
	size_t strings_base = header_size + 4 + (size_t)count * 8;

	/* The first item's data offset marks the end of the name table. */
	uint32_t first_data = rd32(blob + entries_off + 4, le);
	if (first_data > blob_len - header_size ||
	    strings_base > header_size + first_data)
		die("bad ICU name table");
	size_t names_end = header_size + first_data;

	const char *first_name = (const char *)blob +
		header_size + rd32(blob + entries_off, le);
	if ((const uint8_t *)first_name >= blob + names_end ||
	    !memchr(first_name, 0, (size_t)(blob + names_end -
					    (const uint8_t *)first_name)))
		die("bad ICU item name");
	const char *slash = strchr(first_name, '/');
	if (!slash)
		die("unsupported old-style ICU .dat package");
	size_t prefix_len = (size_t)(slash - first_name) + 1;

	struct item *items = NULL;
	size_t n = 0;
	uint32_t prev_data = 0;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t name_off = rd32(blob + entries_off + (size_t)i * 8, le);
		uint32_t data_off = rd32(blob + entries_off + (size_t)i * 8 + 4, le);
		if (data_off > blob_len - header_size)
			die("ICU item data outside package");
		if (i && data_off < prev_data)
			die("ICU item data offsets are not sorted");
		if (name_off >= first_data)
			die("ICU item name outside name table");
		const char *name = (const char *)blob + header_size + name_off;
		size_t name_left = names_end - (header_size + name_off);
		if (!memchr(name, 0, name_left))
			die("unterminated ICU item name");
		if (strlen(name) < prefix_len ||
		    memcmp(name, first_name, prefix_len) != 0)
			die("inconsistent ICU package prefix");

		uint32_t next_data = i + 1 < count ?
			rd32(blob + entries_off + (size_t)(i + 1) * 8 + 4, le) :
			(uint32_t)(blob_len - header_size);
		if (next_data < data_off ||
		    next_data > blob_len - header_size)
			die("bad ICU item length");
		uint32_t len = next_data - data_off;
		prev_data = data_off;

		if (!keep_item(name + prefix_len))
			continue;
		items = realloc(items, (n + 1) * sizeof *items);
		if (!items)
			die("out of memory");
		items[n].name = name;
		items[n].data = blob + header_size + data_off;
		items[n].len = len;
		items[n].out_len = align_up(len, 16);
		if (items[n].out_len < len)
			die("ICU item too large");
		n++;
	}
	if (n == 0)
		die("ICU filter kept no items");

	qsort(items, n, sizeof *items, cmp_item);
	*out_items = items;
	*out_n = n;
}

static uint8_t *pack_icu_dat(const uint8_t *blob, int le,
			     const struct item *items, size_t n,
			     size_t *out_len)
{
	size_t header_size = rd16(blob, le);
	size_t names_len = 0;
	for (size_t i = 0; i < n; i++)
		names_len += strlen(items[i].name) + 1;
	size_t base = 4 + n * 8;
	if (base > UINT32_MAX || names_len > UINT32_MAX - base)
		die("ICU package too large");
	size_t data_start = align_up(base + names_len, 16);
	size_t pad = data_start - (base + names_len);
	size_t data_len = 0;
	for (size_t i = 0; i < n; i++) {
		if (data_len > SIZE_MAX - items[i].out_len)
			die("ICU package too large");
		data_len += items[i].out_len;
	}
	if (header_size > SIZE_MAX - data_start - data_len ||
	    header_size + data_start + data_len > UINT32_MAX)
		die("ICU package too large");
	size_t total = header_size + data_start + data_len;
	uint8_t *out = calloc(1, total);
	if (!out)
		die("out of memory");
	memcpy(out, blob, header_size);
	wr32(out + header_size, (uint32_t)n, le);

	size_t name_cursor = base;
	size_t data_cursor = data_start;
	for (size_t i = 0; i < n; i++) {
		wr32(out + header_size + 4 + i * 8,
		     (uint32_t)name_cursor, le);
		wr32(out + header_size + 4 + i * 8 + 4,
		     (uint32_t)data_cursor, le);
		size_t nl = strlen(items[i].name) + 1;
		memcpy(out + header_size + name_cursor, items[i].name, nl);
		name_cursor += nl;
		memcpy(out + header_size + data_cursor, items[i].data,
		       items[i].len);
		if (items[i].out_len > items[i].len)
			memset(out + header_size + data_cursor + items[i].len,
			       0xaa, items[i].out_len - items[i].len);
		data_cursor += items[i].out_len;
	}
	memset(out + header_size + base + names_len, 0xaa, pad);
	*out_len = total;
	return out;
}

static uint32_t elf_hash(const char *name)
{
	uint32_t h = 0;
	for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
		h = (h << 4) + *p;
		uint32_t g = h & 0xf0000000u;
		if (g)
			h ^= g >> 24;
		h &= ~g;
	}
	return h;
}

struct elf_meta {
	int is64;
	int le;
	uint8_t ident[16];
	uint16_t machine;
	uint32_t flags;
	size_t page_align;
	char symbol[128];
	char soname[128];
	const uint8_t *blob;
	size_t blob_len;
};

static void parse_elf(const uint8_t *elf, size_t elf_len, struct elf_meta *m)
{
	memset(m, 0, sizeof *m);
	if (elf_len < 64 || memcmp(elf, "\177ELF", 4) != 0)
		die("not an ELF file");
	int is64 = elf[4] == 2 ? 1 : 0;
	if (elf[4] != 1 && elf[4] != 2)
		die("unsupported ELF class");
	int le = elf[5] == 1;
	if (elf[5] != 1 && elf[5] != 2)
		die("unsupported ELF data encoding");
	m->is64 = is64;
	m->le = le;
	memcpy(m->ident, elf, 16);
	m->machine = rd16(elf + 18, le);
	m->flags = is64 ? rd32(elf + 48, le) : rd32(elf + 36, le);

	uint64_t phoff, phentsize, phnum;
	uint64_t shoff, shentsize, shnum, shstrndx;
	if (is64) {
		phoff = rd64(elf + 0x20, le);
		shentsize = rd16(elf + 0x3a, le);
		shnum = rd16(elf + 0x3c, le);
		shstrndx = rd16(elf + 0x3e, le);
		shoff = rd64(elf + 0x28, le);
		phentsize = rd16(elf + 0x36, le);
		phnum = rd16(elf + 0x38, le);
	} else {
		phoff = rd32(elf + 0x1c, le);
		shentsize = rd16(elf + 0x2e, le);
		shnum = rd16(elf + 0x30, le);
		shstrndx = rd16(elf + 0x32, le);
		shoff = rd32(elf + 0x20, le);
		phentsize = rd16(elf + 0x2a, le);
		phnum = rd16(elf + 0x2c, le);
	}
	if (phoff > elf_len || phnum == 0 ||
	    phentsize < (is64 ? 56u : 32u) ||
	    phnum > (elf_len - phoff) / phentsize)
		die("bad ELF program headers");
	size_t max_align = 0;
	for (uint64_t i = 0; i < phnum; i++) {
		const uint8_t *p = elf + phoff + i * phentsize;
		uint32_t ptype = rd32(p, le);
		uint64_t palign;
		if (is64) {
			ptype = rd32(p, le);
			palign = rd64(p + 48, le);
		} else {
			ptype = rd32(p, le);
			palign = rd32(p + 28, le);
		}
		if (ptype == PT_LOAD && palign > max_align)
			max_align = (size_t)palign;
	}
	if (max_align < 0x1000)
		max_align = 0x1000;
	if ((max_align & (max_align - 1)) != 0)
		die("bad ELF segment alignment");
	m->page_align = max_align;

	if (shentsize < (is64 ? 64u : 40u) || shnum == 0 ||
	    shstrndx >= shnum || shoff > elf_len ||
	    shnum > (elf_len - shoff) / shentsize)
		die("bad ELF section headers");
	struct section *secs = calloc((size_t)shnum, sizeof *secs);
	if (!secs)
		die("out of memory");
	for (uint64_t i = 0; i < shnum; i++) {
		const uint8_t *p = elf + shoff + i * shentsize;
		struct section *s = &secs[i];
		s->name = rd32(p, le);
		s->type = rd32(p + 4, le);
		if (is64) {
			s->addr = rd64(p + 16, le);
			s->offset = rd64(p + 24, le);
			s->size = rd64(p + 32, le);
			s->link = rd32(p + 40, le);
			s->entsize = rd64(p + 56, le);
		} else {
			s->addr = rd32(p + 12, le);
			s->offset = rd32(p + 16, le);
			s->size = rd32(p + 20, le);
			s->link = rd32(p + 24, le);
			s->entsize = rd32(p + 36, le);
		}
		if (s->offset > elf_len || s->size > elf_len - s->offset)
			die("section outside ELF file");
	}
	struct section *shstr = &secs[shstrndx];
	struct section *dynsym = NULL, *dynamic = NULL;
	for (uint64_t i = 0; i < shnum; i++) {
		if (secs[i].name >= shstr->size)
			continue;
		const char *n = (const char *)(elf + shstr->offset + secs[i].name);
		size_t left = (size_t)(shstr->size - secs[i].name);
		if (!memchr(n, 0, left))
			continue;
		if (!strcmp(n, ".dynsym"))
			dynsym = &secs[i];
		else if (!strcmp(n, ".dynamic"))
			dynamic = &secs[i];
	}
	if (!dynsym || dynsym->link >= shnum)
		die("no usable .dynsym section");
	struct section *dynstr = &secs[dynsym->link];
	uint64_t sym_ent = dynsym->entsize ? dynsym->entsize : (is64 ? 24 : 16);
	if (sym_ent < (is64 ? 24u : 16u))
		die("bad .dynsym entry size");
	for (uint64_t off = 0; off + sym_ent <= dynsym->size; off += sym_ent) {
		const uint8_t *p = elf + dynsym->offset + off;
		uint32_t name_off = rd32(p, le);
		uint64_t val, sz;
		uint16_t shndx;
		if (is64) {
			shndx = rd16(p + 6, le);
			val = rd64(p + 8, le);
			sz = rd64(p + 16, le);
		} else {
			val = rd32(p + 4, le);
			sz = rd32(p + 8, le);
			shndx = rd16(p + 14, le);
		}
		if (shndx == 0 || name_off >= dynstr->size)
			continue;
		const char *n = (const char *)(elf + dynstr->offset + name_off);
		size_t left = (size_t)(dynstr->size - name_off);
		if (!memchr(n, 0, left) || strncmp(n, "icudt", 5) != 0)
			continue;
		const char *q = n + 5;
		int digits = 0;
		while (*q >= '0' && *q <= '9') {
			q++;
			digits++;
		}
		if (!digits || strcmp(q, "_dat") != 0)
			continue;
		if (strlen(n) >= sizeof m->symbol)
			die("ICU symbol name too long");
		strcpy(m->symbol, n);
		if (shndx >= shnum)
			die("bad ICU symbol section");
		struct section *datasec = &secs[shndx];
		if (val < datasec->addr)
			die("ICU symbol before its section");
		uint64_t file_off = datasec->offset + (val - datasec->addr);
		if (file_off > elf_len || sz > elf_len - file_off)
			die("ICU data outside ELF");
		m->blob = elf + file_off;
		m->blob_len = (size_t)sz;
		break;
	}
	if (!m->symbol[0] || !m->blob)
		die("no icudtNN_dat symbol in library");

	if (!dynamic || dynamic->link >= shnum)
		die("no usable .dynamic section");
	struct section *dynstr2 = &secs[dynamic->link];
	uint64_t dyn_ent = dynamic->entsize ? dynamic->entsize :
		(is64 ? 16 : 8);
	for (uint64_t off = 0; off + dyn_ent <= dynamic->size;
	     off += dyn_ent) {
		const uint8_t *p = elf + dynamic->offset + off;
		uint64_t tag = is64 ? rd64(p, le) : rd32(p, le);
		uint64_t val = is64 ? rd64(p + 8, le) : rd32(p + 4, le);
		if (tag == DT_NULL)
			break;
		if (tag != DT_SONAME)
			continue;
		if (val >= dynstr2->size)
			die("bad SONAME offset");
		const char *n = (const char *)(elf + dynstr2->offset + val);
		size_t left = (size_t)(dynstr2->size - val);
		if (!memchr(n, 0, left) || strlen(n) >= sizeof m->soname ||
		    strchr(n, '/'))
			die("bad SONAME");
		strcpy(m->soname, n);
		break;
	}
	if (!m->soname[0])
		die("no SONAME in library");
	free(secs);
}

struct out_elf {
	int is64;
	int le;
	uint8_t *buf;
	size_t len;
	uint64_t hash_off, hash_size;
	uint64_t dynsym_off, dynsym_size, sym_entsize;
	uint64_t dynstr_off, dynstr_size;
	uint64_t rodata_off, rodata_size;
	uint64_t dyn_off, dyn_vaddr, dyn_size, dyn_entsize;
	uint64_t seg0_end;
	uint64_t shstr_off, shstr_size;
	uint64_t shoff, shentsize;
	uint32_t sym_name_off, soname_off;
};

static void shdr(struct out_elf *e, size_t idx, uint32_t name, uint32_t type,
		 uint64_t flags, uint64_t addr, uint64_t off, uint64_t size,
		 uint32_t link, uint32_t info, uint64_t align, uint64_t entsize)
{
	uint8_t *p = e->buf + e->shoff + idx * e->shentsize;
	memset(p, 0, (size_t)e->shentsize);
	if (e->is64) {
		wr32(p, name, e->le);
		wr32(p + 4, type, e->le);
		wr64(p + 8, flags, e->le);
		wr64(p + 16, addr, e->le);
		wr64(p + 24, off, e->le);
		wr64(p + 32, size, e->le);
		wr32(p + 40, link, e->le);
		wr32(p + 44, info, e->le);
		wr64(p + 48, align, e->le);
		wr64(p + 56, entsize, e->le);
	} else {
		wr32(p, name, e->le);
		wr32(p + 4, type, e->le);
		wr32(p + 8, (uint32_t)flags, e->le);
		wr32(p + 12, (uint32_t)addr, e->le);
		wr32(p + 16, (uint32_t)off, e->le);
		wr32(p + 20, (uint32_t)size, e->le);
		wr32(p + 24, link, e->le);
		wr32(p + 28, info, e->le);
		wr32(p + 32, (uint32_t)align, e->le);
		wr32(p + 36, (uint32_t)entsize, e->le);
	}
}

static void phdr(struct out_elf *e, size_t idx, uint32_t type, uint32_t flags,
		 uint64_t off, uint64_t vaddr, uint64_t filesz, uint64_t memsz,
		 uint64_t align)
{
	uint8_t *p = e->buf + (e->is64 ? 64 : 52) + idx * (e->is64 ? 56 : 32);
	if (e->is64) {
		wr32(p, type, e->le);
		wr32(p + 4, flags, e->le);
		wr64(p + 8, off, e->le);
		wr64(p + 16, vaddr, e->le);
		wr64(p + 24, vaddr, e->le);
		wr64(p + 32, filesz, e->le);
		wr64(p + 40, memsz, e->le);
		wr64(p + 48, align, e->le);
	} else {
		wr32(p, type, e->le);
		wr32(p + 4, (uint32_t)off, e->le);
		wr32(p + 8, (uint32_t)vaddr, e->le);
		wr32(p + 12, (uint32_t)vaddr, e->le);
		wr32(p + 16, (uint32_t)filesz, e->le);
		wr32(p + 20, (uint32_t)memsz, e->le);
		wr32(p + 24, flags, e->le);
		wr32(p + 28, (uint32_t)align, e->le);
	}
}

static void build_elf(const struct elf_meta *m, const uint8_t *dat,
		      size_t dat_len, uint8_t **out_buf, size_t *out_len)
{
	struct out_elf e;
	memset(&e, 0, sizeof e);
	e.is64 = m->is64;
	e.le = m->le;
	size_t ehsize = e.is64 ? 64 : 52;
	e.shentsize = e.is64 ? 64 : 40;
	e.sym_entsize = e.is64 ? 24 : 16;
	e.dyn_entsize = e.is64 ? 16 : 8;
	size_t phentsize = e.is64 ? 56 : 32;
	size_t phnum = 4;

	size_t cur = ehsize + phnum * phentsize;
	cur = align_up(cur, e.is64 ? 8 : 4);
	e.hash_off = cur;
	e.hash_size = 4 * (2 + 1 + 2);
	cur = align_up(cur + e.hash_size, e.is64 ? 8 : 4);
	e.dynsym_off = cur;
	e.dynsym_size = 2 * e.sym_entsize;
	cur = align_up(cur + e.dynsym_size, 1);
	e.dynstr_off = cur;
	size_t symlen = strlen(m->symbol);
	size_t sonamelen = strlen(m->soname);
	e.sym_name_off = 1;
	e.soname_off = (uint32_t)(1 + symlen + 1);
	e.dynstr_size = e.soname_off + sonamelen + 1;
	cur = align_up(cur + e.dynstr_size, 16);
	e.rodata_off = cur;
	e.rodata_size = dat_len;
	cur += dat_len;
	e.seg0_end = cur;

	e.dyn_vaddr = align_up(cur, m->page_align);
	e.dyn_off = e.dyn_vaddr;
	e.dyn_size = 7 * e.dyn_entsize;
	cur = e.dyn_vaddr + e.dyn_size;
	e.shstr_off = cur;
	const char *shstr = "\0.hash\0.dynsym\0.dynstr\0.rodata\0.dynamic\0.shstrtab\0";
	e.shstr_size = sizeof("\0.hash\0.dynsym\0.dynstr\0.rodata\0.dynamic\0.shstrtab\0") - 1;
	cur = e.shstr_off + e.shstr_size;
	cur = align_up(cur, 8);
	e.shoff = cur;
	e.len = e.shoff + 7 * e.shentsize;
	if (e.len > UINT32_MAX && !e.is64)
		die("output ELF too large for ELF32");
	e.buf = calloc(1, e.len);
	if (!e.buf)
		die("out of memory");

	/* ELF header */
	uint8_t *h = e.buf;
	memcpy(h, m->ident, 16);
	h[4] = e.is64 ? 2 : 1;
	h[5] = e.le ? 1 : 2;
	h[6] = 1;
	if (e.is64) {
		wr16(h + 16, 3, e.le); /* ET_DYN */
		wr16(h + 18, m->machine, e.le);
		wr32(h + 20, 1, e.le);
		wr64(h + 24, 0, e.le);
		wr64(h + 32, ehsize, e.le); /* e_phoff */
		wr64(h + 40, e.shoff, e.le);
		wr32(h + 48, m->flags, e.le);
		wr16(h + 52, (uint16_t)ehsize, e.le);
		wr16(h + 54, (uint16_t)phentsize, e.le);
		wr16(h + 56, (uint16_t)phnum, e.le);
		wr16(h + 58, (uint16_t)e.shentsize, e.le);
		wr16(h + 60, 7, e.le);
		wr16(h + 62, 6, e.le);
	} else {
		wr16(h + 16, 3, e.le);
		wr16(h + 18, m->machine, e.le);
		wr32(h + 20, 1, e.le);
		wr32(h + 24, 0, e.le);
		wr32(h + 28, (uint32_t)ehsize, e.le);
		wr32(h + 32, (uint32_t)e.shoff, e.le);
		wr32(h + 36, m->flags, e.le);
		wr16(h + 40, (uint16_t)ehsize, e.le);
		wr16(h + 42, (uint16_t)phentsize, e.le);
		wr16(h + 44, (uint16_t)phnum, e.le);
		wr16(h + 46, (uint16_t)e.shentsize, e.le);
		wr16(h + 48, 7, e.le);
		wr16(h + 50, 6, e.le);
	}

	/* Program headers */
	phdr(&e, 0, PT_LOAD, PF_R, 0, 0, e.seg0_end, e.seg0_end,
	     m->page_align);
	phdr(&e, 1, PT_LOAD, PF_R | PF_W, e.dyn_off, e.dyn_vaddr, e.dyn_size,
	     e.dyn_size, m->page_align);
	phdr(&e, 2, PT_DYNAMIC, PF_R | PF_W, e.dyn_off, e.dyn_vaddr,
	     e.dyn_size, e.dyn_size, e.is64 ? 8 : 4);
	phdr(&e, 3, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 16);

	/* SysV hash table: one bucket, chain for symbols 0 and 1. */
	uint8_t *hash = e.buf + e.hash_off;
	wr32(hash, 1, e.le);
	wr32(hash + 4, 2, e.le);
	wr32(hash + 8, 1, e.le);  /* bucket[0] = 1 */
	wr32(hash + 12, 0, e.le); /* chain[0] */
	wr32(hash + 16, 0, e.le); /* chain[1] */
	(void)elf_hash(m->symbol); /* hash % 1 is always 0 */

	/* .dynsym */
	uint8_t *sym = e.buf + e.dynsym_off;
	uint8_t *s = sym + e.sym_entsize;
	wr32(s, e.sym_name_off, e.le);
	if (e.is64) {
		s[4] = 0x11; /* STB_GLOBAL | STT_OBJECT */
		s[5] = 0;
		wr16(s + 6, 4, e.le); /* .rodata section index */
		wr64(s + 8, e.rodata_off, e.le);
		wr64(s + 16, dat_len, e.le);
	} else {
		wr32(s + 4, (uint32_t)e.rodata_off, e.le);
		wr32(s + 8, (uint32_t)dat_len, e.le);
		s[12] = 0x11;
		s[13] = 0;
		wr16(s + 14, 4, e.le);
	}

	/* .dynstr */
	uint8_t *dynstr = e.buf + e.dynstr_off;
	dynstr[0] = 0;
	memcpy(dynstr + e.sym_name_off, m->symbol, symlen + 1);
	memcpy(dynstr + e.soname_off, m->soname, sonamelen + 1);

	/* .rodata (the new ICU package) */
	memcpy(e.buf + e.rodata_off, dat, dat_len);

	/* .dynamic */
	struct {
		uint64_t tag, val;
	} dyn[] = {
		{ DT_HASH, e.hash_off },
		{ DT_STRTAB, e.dynstr_off },
		{ DT_SYMTAB, e.dynsym_off },
		{ DT_STRSZ, e.dynstr_size },
		{ DT_SYMENT, e.sym_entsize },
		{ DT_SONAME, e.soname_off },
		{ DT_NULL, 0 },
	};
	for (size_t i = 0; i < sizeof dyn / sizeof dyn[0]; i++) {
		uint8_t *d = e.buf + e.dyn_off + i * e.dyn_entsize;
		if (e.is64) {
			wr64(d, dyn[i].tag, e.le);
			wr64(d + 8, dyn[i].val, e.le);
		} else {
			if (dyn[i].tag > UINT32_MAX ||
			    dyn[i].val > UINT32_MAX)
				die("dynamic value too large for ELF32");
			wr32(d, (uint32_t)dyn[i].tag, e.le);
			wr32(d + 4, (uint32_t)dyn[i].val, e.le);
		}
	}

	/* .shstrtab */
	memcpy(e.buf + e.shstr_off, shstr, e.shstr_size);

	/* Section headers */
	shdr(&e, 0, 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0);
	shdr(&e, 1, 1, SHT_HASH, SHF_ALLOC, e.hash_off, e.hash_off,
	     e.hash_size, 2, 0, e.is64 ? 8 : 4, 4);
	shdr(&e, 2, 7, SHT_DYNSYM, SHF_ALLOC, e.dynsym_off, e.dynsym_off,
	     e.dynsym_size, 3, 1, e.is64 ? 8 : 4, e.sym_entsize);
	shdr(&e, 3, 15, SHT_STRTAB, SHF_ALLOC, e.dynstr_off, e.dynstr_off,
	     e.dynstr_size, 0, 0, 1, 0);
	shdr(&e, 4, 23, SHT_PROGBITS, SHF_ALLOC, e.rodata_off,
	     e.rodata_off, e.rodata_size, 0, 0, 16, 0);
	shdr(&e, 5, 31, SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, e.dyn_vaddr,
	     e.dyn_off, e.dyn_size, 3, 0, e.is64 ? 8 : 4, e.dyn_entsize);
	shdr(&e, 6, 40, SHT_STRTAB, 0, 0, e.shstr_off, e.shstr_size,
	     0, 0, 1, 0);

	*out_buf = e.buf;
	*out_len = e.len;
}

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: %s INPUT_SO OUTPUT_SO [LANG ...]\n",
			argv[0]);
		return 2;
	}
	if (argc > 3) {
		for (int i = 3; i < argc; i++)
			add_langs(argv[i]);
	} else {
		const char *env = getenv("LANGS");
		char *copy = strdup(env && *env ? env : "en");
		if (!copy)
			die("out of memory");
		add_langs(copy);
		free(copy);
	}
	if (!nlangs)
		die("no languages given");

	struct stat st;
	if (stat(argv[1], &st) != 0)
		die("cannot stat input");
	size_t elf_len;
	uint8_t *elf = read_file(argv[1], &elf_len);
	struct elf_meta meta;
	parse_elf(elf, elf_len, &meta);

	struct item *items;
	size_t nitems;
	filter_icu_dat(meta.blob, meta.blob_len, meta.le, &items, &nitems);
	uint8_t *dat;
	size_t dat_len;
	dat = pack_icu_dat(meta.blob, meta.le, items, nitems, &dat_len);

	uint8_t *out;
	size_t out_len;
	build_elf(&meta, dat, dat_len, &out, &out_len);
	write_file(argv[2], out, out_len, st.st_mode);

	fprintf(stderr,
		"shrink-icu: kept %zu items, data %zu -> %zu bytes, wrote %zu bytes, SONAME %s\n",
		nitems, meta.blob_len, dat_len, out_len, meta.soname);

	free(out);
	free(dat);
	free(items);
	free(elf);
	for (int i = 0; i < nlangs; i++)
		free(langs[i]);
	free(langs);
	return 0;
}
