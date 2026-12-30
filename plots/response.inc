\usepackage[charter]{mathdesign}
\usepackage{XCharter}
\usepackage{pgfplots}
\usepgfplotslibrary{groupplots}

% Keep the same axes and palette without the local Sturdy Statistics package.
\IfFileExists{sturdystatsplots.sty}{\usepackage{sturdystatsplots}}{%
  \pgfplotsset{every axis/.style={scale only axis,thick,enlargelimits=false}}
  \definecolor{nu-gold}{HTML}{DAA520}
  \definecolor{color2}{HTML}{8C3BFF}
  \definecolor{nu-red}{HTML}{D60000}
  \definecolor{nu-blue}{HTML}{191970}
}
\pgfplotsset{compat=1.18}

% Select by protocol name so the curves do not depend on CSV row order.
\newcommand{\series}[3]{%
  \addplot[ultra thick,#3,filter discard warning=false,
    x filter/.code={%
      \edef\currentprotocol{\thisrow{protocol}}%
      \def\wantedprotocol{#1}%
      \ifx\currentprotocol\wantedprotocol\else\def\pgfmathresult{}\fi
    }]
    table[col sep=comma,x=batch_size,y expr={\metric}] {\results};
  \ifshowlegend\addlegendentry{#2}\fi
}

\newif\ifshowlegend
\newcommand{\curves}[1]{%
  \def\results{data/response/#1-summary.csv}%
  \series{google}{Google}{nu-blue}
  \series{rfc}{RFC v1}{nu-gold}
  % The typed and RFC curves nearly coincide at most sizes.
  \series{ietf}{Typed IETF}{color2,dashed}
  \series{p384}{P-384}{nu-red}
}

% Arguments: value, panel suffix, vertical label, M5 scale, Graviton2 scale.
\newcommand{\responseplots}[5]{%
  \def\metric{#1}%
  \pagecolor{white}
  \begin{tikzpicture}
    \begin{groupplot}[
      group style={group size=2 by 1,horizontal sep=0.55in},
      width=3.35in,height=2.1in,scale only axis,
      axis line style={thick},tick style={thick,black},axis on top=false,
      title style={font=\bfseries},
      xlabel={Requests per batch},
      xmode=log,log basis x=2,enlarge x limits=0.03,
      xtick={1,4,16,64,128,256,1024,4096},
      xticklabels={1,4,16,64,128,256,1024,4096},
      xticklabel style={font=\small},
      ymin=0,ymajorgrids=true,major grid style={gray!45,thin},
      legend style={draw=none,fill=none,legend columns=-1,
        at={(1,-0.23)},xshift=0.275in,anchor=north,
        /tikz/every even column/.append style={column sep=1.2em}},
    ]
      \nextgroupplot[title={Apple M5, #2},ylabel={#3},#4]
        \showlegendtrue
        \curves{m5}
      \nextgroupplot[title={AWS Graviton2, #2},#5]
        \showlegendfalse
        \curves{graviton2}
    \end{groupplot}
  \end{tikzpicture}%
}
