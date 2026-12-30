SOURCES := $(wildcard *.tex)
PDFS := $(SOURCES:.tex=.pdf)
PNGS := $(SOURCES:.tex=.png)
RESPONSE := response-1w response-2w response-speedup
SUMMARIES := data/response/m5-summary.csv data/response/graviton2-summary.csv

.PHONY: all response clean
all: $(PNGS) $(PDFS)
response: $(addsuffix .png,$(RESPONSE)) $(addsuffix .pdf,$(RESPONSE))

$(addsuffix .pdf,$(RESPONSE)): response.inc $(SUMMARIES)
throughput.pdf fix.pdf: $(wildcard data/*.txt)

%.pdf: %.tex
	pdflatex -interaction=nonstopmode -halt-on-error $<

%.png: %.pdf
	gs -sDEVICE=pngalpha -dBATCH -dNOPAUSE -r300 -sOutputFile=$@ $<

clean:
	rm -f $(PDFS) $(PNGS) $(SOURCES:.tex=.log) $(SOURCES:.tex=.aux)
