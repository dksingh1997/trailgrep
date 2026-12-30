/* Client-side search over the JSON index the build writes (see sitegen/search.py).
   A query word matches the start of a word in the page. A question can be typed as it is
   asked: words that name no subject ("how", "do", "the") are left out when the query has
   other words, and a word in another form ("crashes", "stored", "writing") also matches
   its other forms as whole words. Every word that is left must match somewhere, except
   that a page may miss one word of a query of three or more.

   Pages are ranked by one score. Each searched word counts where the page is most about
   it: in its title or its address, by the share of that name that the question asks for,
   else in the folder it is in, else in its headings, its description and its text. A word
   that few pages have counts for more than one that most have, so "cloudtrail" decides
   before "logs" does. So a page whose title the question covers whole comes before one
   whose longer title only contains the words, and a title that has the question as it was
   typed, question words included, before both: that is what puts "What is SIEM?" first
   for "what is a SIEM", where the word "siem" alone is in the title of forty pages.

   A question about how to do one thing is answered by a part of a page. A heading, and a
   clause of the description, which lists what the page is for, count for the question as
   a whole as a title does, each by the share of it that the question is: the heading
   "Set retention, access and backup" is half about "how do I set retention", and it used
   to count as if it were all about it. The order in which the words are typed counts for
   nothing: the same words give every page the same score in any order. */
(function (root) {
  "use strict";

  function hay(text) {
    var lower = String(text || "").toLowerCase();
    return " " + lower.replace(/[^a-z0-9_.:\-\/]+/g, " ") + " " + lower.replace(/[^a-z0-9]+/g, " ") + " ";
  }

  /* A text in lower case, without what is joined to a word with an apostrophe: "what's" is
     "what", "the server's" is "the server" and "don't" is "don". */
  function lowerCase(text) {
    return String(text || "").toLowerCase()
      .replace(/([a-z0-9])['\u2019][a-z]*/g, function (all, before) { return before; });
  }

  /* The words of a query. It is cut where the text of a page is cut (see hay): at spaces
     and at the signs that no word of a page keeps, so "att&ck" is "att" and "ck" as it is
     in the page, and "(cloudtrail)" is "cloudtrail". A name keeps the dots, dashes, colons,
     slashes and underscores inside it. A letter of another alphabet stays in its word,
     which then matches nothing, and does not leave the letters around it as words. */
  function terms(query) {
    return lowerCase(query).split(/[\s!"#$%&'()*+,;<=>?@\[\\\]^`{|}~]+/).map(function (term) {
      return term.replace(/^[^a-z0-9_]+|[^a-z0-9_]+$/g, "");
    }).filter(function (term) { return term.length > 0; });
  }

  // Without a prototype: "constructor" is a word like any other, not a filler word.
  var FILLER = Object.create(null);
  ("a about am an and any are as at be been being but by can could did do does doing for " +
   "from had has have how i if in into is it its many me much my of on or our should so " +
   "some than that the their them then there these they this those to up us was we were " +
   "what when where which who whom why will with would you your " +
   "between difference differences during per through via within without " +
   "explain find get know mean means need please see show tell want " +
   // What is left of "don't", "isn't" and the like without the ending after the apostrophe.
   "aren couldn didn doesn don hadn hasn haven isn shouldn wasn weren won wouldn").split(" ")
    .forEach(function (word) { FILLER[word] = true; });
  var VERB = ["", "s", "es", "e", "ed", "ing", "ion", "ions"];

  /* The words of a query that are searched: all of them, without the filler words when
     other words are left. "where" alone is still searched as "where". */
  function asked(query) {
    var all = terms(query);
    var kept = all.filter(function (word) { return !FILLER[word]; });
    return kept.length ? kept : all;
  }

  /* "runn", what is left of "running", is "run". */
  function single(base) {
    var last = base.charAt(base.length - 1);
    return base.length > 3 && last === base.charAt(base.length - 2) && "bdgmnprt".indexOf(last) >= 0 ?
      base.slice(0, -1) : base;
  }

  /* The other forms of a query word that is inflected, to match as whole words: "crashes"
     also asks for "crash", "crashed" and "crashing". A word in its base form has few or
     none, because a query word already matches the start of its longer forms. Names with
     digits, dots or underscores are left as they are. */
  function forms(word) {
    var match;
    var base = null;
    var endings = VERB;
    if (!/^[a-z]{4,}$/.test(word)) { return []; }
    if ((match = /^(.{3,})ies$/.exec(word))) {
      return [match[1] + "y", match[1] + "ied", match[1] + "ying"];
    }
    if ((match = /^(.{2,}(?:s|x|z|ch|sh))es$/.exec(word))) { base = match[1]; }
    else if (/[^su]s$/.test(word) && !/is$/.test(word)) { return [word.slice(0, -1)]; }
    else if ((match = /^(.{4,})ing$/.exec(word))) { base = single(match[1]); }
    else if ((match = /^(.{4,})ed$/.exec(word))) { base = single(match[1]); }
    else if ((match = /^(.{4,})ions?$/.exec(word))) { base = match[1]; }
    else if ((match = /^(.{4,})e$/.exec(word))) { base = match[1]; endings = ["ing", "ion", "ions"]; }
    // A short word has only its "-ing" form and back: "tune" and "tuning", "size" and
    // "sizing". "-ion" would make "notion" of "note", and "string" is no form of "stre".
    else if ((match = /^(.{3})ing$/.exec(word)) && /[aeiouy]/.test(match[1])) {
      return [match[1] + "e", match[1] + "es", match[1] + "ed"];
    }
    else if ((match = /^(.{3})e$/.exec(word))) { return [match[1] + "ing"]; }
    if (base === null) { return []; }
    return endings.map(function (ending) { return base + ending; })
      .filter(function (form) { return form !== word; });
  }

  /* 2 when the text has a word that starts with the query word, 1 when it has one of the
     word's other forms, 0 when it has neither. */
  function found(text, word) {
    if (text.indexOf(word.needle) >= 0) { return 2; }
    for (var i = 0; i < word.forms.length; i += 1) {
      if (text.indexOf(word.forms[i]) >= 0) { return 1; }
    }
    return 0;
  }

  /* What one query word is worth on a page, by where it is found. The page's names (its
     title and its address) say what it is about, and a name counts by the share of it that
     the question asks for: all of "Performance" for "performance", a sixth of "How to
     measure log ingestion latency and find the slow step" for "slow". A long title that
     has one word of the question is not named for the question, and without the share it
     came before the page with a part on a slow query for "why is my search slow". The
     value is for a name that is asked for whole, and it sets how long a title may be
     before a page with a heading, a summary and text about the word (46 in all) comes
     before it: at 200 a title of four words with one of them asked for still comes first
     and one of five does not. At 150 "how do I set retention" loses the page named
     "Retention and deletion" to a guide that has a heading on it among others; at 250
     "how do I check a query without running it" loses the page that has that heading to
     the page named "Query". The three values are close on purpose: a name that has the
     word in any form is about it, and the lower ones only put the word as typed first. */
  var NAME = 200;        // the word as typed, or its plural, is a word of the title or the address
  var NAME_START = 180;  // a longer word of a name starts with it ("detect" in "Detections")
  var NAME_FORM = 170;   // a name has another form of it ("writing" for "write")
  /* A folder above the page in its address ("ingestion" of "docs/ingestion/sources/okta/")
     says where the page belongs: that share of what a name asked for whole is worth. A
     quarter is a little more than a page collects without a name (50 against 46), which
     puts the pages of a section before articles that mention its subject, and too little
     to pass a page whose own name the question asks for by more than a quarter. */
  var FOLDER = 0.25;
  /* Without a name, the places that mention the word add up: a heading says that the page
     has a part about it, the description that the part matters, the text only that the
     word is there. Each place is worth more than all the places after it together, so a
     heading decides before the description and the description before the text; another
     form of the word is worth about two thirds of the word as typed. */
  var HEADING = 30;
  var HEADING_FORM = 20;
  var DESCRIPTION = 12;
  var DESCRIPTION_FORM = 8;
  var BODY = 4;
  var BODY_FORM = 2;
  /* A title that has the question as it was typed, question words included, or an address
     that is the question: "What is SIEM? ..." for "what is a siem". Worth half a name
     more for every word that is searched. At 150 a heading that is half about the
     question passes the page that is named for its subject ("how do I set retention");
     at 50 a page named for one word of the question passes the page with a part that is
     the question ("how do I check a query without running it"). A title that has all the
     searched words next to each other, "Testing rules" for "test rule", counts by the
     share of the title that those words are, so a long title that only contains the
     question does not come before the page that is named for its subject. A title of two
     words or more that the question has whole and asks more than, as "rotate api keys"
     has "API keys", counts for its own words. The order in which the words were typed
     counts for nothing: "slow search why" is the question "why is my search slow".

     A heading and a clause of the description are held against the question in the same
     three ways and count for as much, a heading and a clause together for no more than a
     title: see `about`. What keeps a part of a page behind a page that is named for the
     question is what the words are worth in a name and in a heading, not a smaller value
     here. */
  var PHRASE = 100;
  /* A description that has every searched word, anywhere in it, says that the page as a
     whole is about the question: it is the summary of the page. Worth a fifth of a title
     that is the question. At two fifths a summary that lists many subjects passes the
     page that is named for one of them, as a page on commands for users and API keys did
     for "rotate api keys"; with nothing, the page whose summary speaks of a search and of
     a slow query is a few points from one that has "slow" in a heading on rules and
     "search" somewhere in its text (107 and 101 for "why is my search slow"). */
  var SUMMARY = 20;
  var EXACT = 1000;  // the title is the question, in any order of its words: nothing is before it
  /* A question is searched by its first words. Every word costs a pass over the text of
     every page, so a page of text pasted into the box would hold the browser for seconds
     at each key; a question that someone types has fewer words than this once the filler
     words are left out. Which words are the first is all that their order decides. */
  var MAX_SEARCHED = 12;

  /* The little words that join the words of a question or of a title, which a reader adds
     and leaves out freely. They are left out when the two are compared as they were
     written: "what is a SIEM" asks for the page "What is SIEM?", and "backup restore" for
     "Backup and restore". The other words stay: "metrics" and "alerts" are not next to each
     other in "SOC metrics that explain why alerts wait". "is" and "are" are among them, so
     that "what's a SIEM", which is read as "what a SIEM", asks what "what is a SIEM" asks. */
  var LITTLE = Object.create(null);
  "a an and are as at by for from in into is of on or the to with".split(" ")
    .forEach(function (word) { LITTLE[word] = true; });

  function nameWords(text) {
    return lowerCase(text).split(/[^a-z0-9]+/).filter(function (word) {
      return word.length > 1 && !FILLER[word];
    });
  }

  /* The words of a text in their order, without the little words and the punctuation. */
  function inOrder(text) {
    return lowerCase(text).split(/[^a-z0-9]+/).filter(function (word) {
      return word.length > 0 && !LITTLE[word];
    });
  }

  /* The clauses of a description. A description lists what its page is for, one clause for
     each thing: "Set the rate limits of the server, know the size limit of each request,
     repeat a create safely with an idempotency key, ...". A clause ends at a comma, a
     semicolon, a colon or the end of a sentence, and at a parenthesis; a dot inside a
     name, "trailgrep.yaml", ends nothing. */
  function clauses(text) {
    return String(text || "").split(/[,;:.!?]+(?:\s+|$)|[()]+/).filter(function (clause) {
      return inOrder(clause).length > 0;
    });
  }

  /* Add the lower-cased haystacks to each page once. */
  function prepare(index) {
    var pages = (index && index.pages) || [];
    if (pages.length && index._longest === undefined) { index._longest = 0; }
    pages.forEach(function (page) {
      if (page._t !== undefined) { return; }
      // The own name of a page in its address is the last part of the path, "what-is-siem"
      // of "docs/siem/what-is-siem/"; the parts before it are the folders it is in.
      var parts = String(page.u || "").split("/").filter(function (part) { return part.length > 0; });
      var name = parts.length ? parts[parts.length - 1] : "";
      page._t = hay(page.t);
      // An address is searched as it is written and by its words: "aws-cloudtrail", the
      // name of a source type, and "aws cloudtrail" both find "sources/aws-cloudtrail/".
      page._a = hay(name);
      page._f = hay(parts.slice(0, -1).join(" "));
      page._d = hay(page.d);
      page._h = (page.h || []).map(function (heading) { return hay(heading[0]); });
      page._x = " " + (page.x || "") + " ";
      page._w = nameWords(page.t);
      page._n = nameWords(name);
      // The title, the own name, the headings and the clauses of the description as they
      // read, to hold against the question as it was typed, and the length of the longest
      // of them. The headings and the clauses also by their content words, as the title is
      // in `_w`: a part of the page is about a question by the share of these it asks for.
      page._to = inOrder(page.t);
      page._ao = inOrder(name);
      page._ho = (page.h || []).map(function (heading) { return inOrder(heading[0]); });
      page._hw = (page.h || []).map(function (heading) { return nameWords(heading[0]); });
      page._do = inOrder(page.d);
      page._co = clauses(page.d).map(inOrder);
      page._cw = clauses(page.d).map(nameWords);
      [page._to, page._ao].concat(page._ho, page._co).forEach(function (list) {
        if (list.length > index._longest) { index._longest = list.length; }
      });
    });
    return pages;
  }

  /* A word of the question, with what it is compared by: the start of a word in a text,
     its other forms as whole words. A question word that is not searched, the "what" of
     "what is siem", is only ever the whole word. */
  function queryWord(text, whole) {
    var others = whole ? [] : forms(text);
    return { text: text, needle: " " + text, others: others, whole: whole === true,
             forms: others.map(function (form) { return " " + form + " "; }) };
  }

  /* The share of a word of a page that a query word asks for: 1 when it is the word, its
     plural or another form of it, the share of its letters when the query has only its
     start ("back" is half of "backfill"), 0 when it is another word. */
  function shareOf(pageWord, word) {
    if (pageWord === word.text) { return 1; }
    if (word.whole) { return 0; }
    return pageWord === word.text + "s" || word.others.indexOf(pageWord) >= 0 ? 1 :
      pageWord.indexOf(word.text) === 0 ? word.text.length / pageWord.length : 0;
  }

  /* The share of a name that the query asks for: 1 when it asks for every word of it. */
  function covered(nameOf, words) {
    if (!nameOf.length) { return 0; }
    var total = 0;
    nameOf.forEach(function (nameWord) {
      var best = 0;
      words.forEach(function (word) { best = Math.max(best, shareOf(nameWord, word)); });
      total += best;
    });
    return total / nameOf.length;
  }

  /* The weight of the searched words that a name has. A word that is written with dashes,
     dots or underscores is in the name when all its parts are ("two-step" is "two" and
     "step" in a title), and each word of the name counts for one word of the question:
     "indexes" typed twice counts twice only for a name that has it twice. */
  function weightIn(list, words) {
    var taken = [];
    var weight = 0;
    words.forEach(function (word) {
      var places = [];
      for (var p = 0; p < word.parts.length; p += 1) {
        var at = -1;
        for (var k = 0; k < list.length && at < 0; k += 1) {
          if (!taken[k] && places.indexOf(k) < 0 && shareOf(list[k], word.parts[p]) > 0) { at = k; }
        }
        if (at < 0) { return; }
        places.push(at);
      }
      if (!places.length) { return; }
      places.forEach(function (k) { taken[k] = true; });
      weight += word.rare;
    });
    return weight;
  }

  /* Whether a list of words has every one of the query words, anywhere and in any order. */
  function hasAll(list, words) {
    for (var i = 0; i < words.length; i += 1) {
      var there = false;
      for (var j = 0; j < list.length && !there; j += 1) { there = shareOf(list[j], words[i]) > 0; }
      if (!there) { return false; }
    }
    return list.length > 0;
  }

  /* Whether every word of a list is one that the query asks for. */
  function hasOnly(list, words) {
    for (var i = 0; i < list.length; i += 1) {
      var asksFor = false;
      for (var j = 0; j < words.length && !asksFor; j += 1) {
        asksFor = shareOf(list[i], words[j]) > 0;
      }
      if (!asksFor) { return false; }
    }
    return list.length > 0;
  }

  /* Whether a list of words has the query words next to each other: as many words as the
     query has, one after the other, each of them asked for and all that is asked for among
     them. The order does not count: "keys api" is next to each other in "Lookup tables,
     users and API keys". With `same`, the words must be the query words themselves, in
     any form, and not only begin with them. */
  function nextToEachOther(list, words, same) {
    var count = words.length;
    for (var at = 0; at + count <= list.length; at += 1) {
      var part = list.slice(at, at + count);
      var matches = true;
      for (var i = 0; i < count && matches; i += 1) {
        var inPart = false;   // the query word is one of the words of this part
        var inQuery = false;  // the word of this part is one of the query words
        for (var j = 0; j < count; j += 1) {
          var here = shareOf(part[j], words[i]);
          var there = shareOf(part[i], words[j]);
          inPart = inPart || (same ? here === 1 : here > 0);
          inQuery = inQuery || (same ? there === 1 : there > 0);
        }
        matches = inPart && inQuery;
      }
      if (matches) { return true; }
    }
    return false;
  }

  /* What a hit of kind 2 (the word) or 1 (another form) is worth in a name. */
  function inName(text, word) {
    var kind = found(text, word);
    if (!kind) { return 0; }
    return kind === 1 ? NAME_FORM :
      text.indexOf(word.needle + " ") >= 0 || text.indexOf(word.needle + "s ") >= 0 ? NAME : NAME_START;
  }

  function search(index, query, limit) {
    // The searched words in the order of the alphabet: the same words typed in another
    // order are then added up in the same order, and give every page the same score.
    var words = asked(query).slice(0, MAX_SEARCHED).sort().map(function (text) {
      var word = queryWord(text, false);
      // What the word is held against a name by: "two-step" is "two" and "step" in a title.
      word.parts = inOrder(text).map(function (part) {
        return part === text ? word : queryWord(part, false);
      });
      return word;
    });
    if (!words.length) { return []; }
    var plain = [];  // the searched words as a title has them, the little words left out
    words.forEach(function (word) { plain = plain.concat(word.parts); });
    var spare = words.length >= 3 ? 1 : 0;  // a question of three words may miss one
    var pages = prepare(index);
    // The question as it was typed, without the little words, when a title, a heading or
    // a clause of a description could be as long. It is a question, and not only the
    // words that are searched, when it has words that are left out of the search: "what
    // is" of "what is siem".
    var typed = inOrder(terms(query).join(" "));
    var typedWords = typed.length <= ((index && index._longest) || 0) ? typed.map(function (word) {
      return queryWord(word, FILLER[word] === true);
    }) : null;
    var isQuestion = typedWords !== null && typed.length > inOrder(asked(query).join(" ")).length;
    var hits = [];
    // Where each word is found on each page, and on how many pages it is found at all.
    words.forEach(function (word) { word.pages = 0; });
    pages.forEach(function (page) {
      var row = [];
      for (var i = 0; i < words.length; i += 1) {
        var word = words[i];
        var best = 0;  // the word itself in a heading counts more than another form
        var at = -1;
        for (var h = 0; h < page._h.length && best < 2; h += 1) {
          var kind = found(page._h[h], word);
          if (kind > best) { best = kind; at = h; }
        }
        var text = found(page._d, word);
        var body = found(page._x, word);
        var hit = { name: Math.max(inName(page._t, word), inName(page._a, word)),
                    folder: FOLDER * inName(page._f, word), at: at };
        hit.rest = (best === 2 ? HEADING : best === 1 ? HEADING_FORM : 0) +
          (text === 2 ? DESCRIPTION : text === 1 ? DESCRIPTION_FORM : 0) +
          (body === 2 ? BODY : body === 1 ? BODY_FORM : 0);
        hit.worth = Math.max(hit.name, hit.folder, hit.rest);
        if (hit.worth) { word.pages += 1; }
        row.push(hit);
      }
      hits.push(row);
    });
    // A word that few pages have says more about a page than one that most have: "logs"
    // and "search" are on nearly every page, "cloudtrail" on a few. This is the usual
    // inverse document frequency; the half and the one keep it above zero for a word that
    // every page has.
    var weightOfAll = 0;
    words.forEach(function (word) {
      word.rare = word.pages ?
        Math.log((pages.length - word.pages + 0.5) / (word.pages + 0.5) + 1) : 0;
      weightOfAll += word.rare;
    });
    /* How much of a part of a page, a heading or a clause of the description, is about the
       question as a whole: a share between 0 and 1. `list` is the part as it reads,
       `content` its content words and `title` those of the title of its page.

       A part that has the searched words next to each other, or the question as it was
       typed, counts by the share of it that the question asks for: all of "Set retention",
       half of "Set retention, access and backup". A part of two words or more that the
       question has whole and asks more than counts for the weight of its own words, as a
       title does: "Check a query without running it" has every searched word of "how do I
       check a query without running it", with words between them that are not searched. A
       part that leaves out what the title of its page says is read under that title: the
       heading "Close with a resolution" of the page "Alerts" is about "how do I close an
       alert". It counts by the share of the title that the question asks for times the
       share of the part, so that a long title with one of the words and a long heading
       with another count for little. A part that has every searched word, but apart, is
       not read under the title: it says the words itself, and says them of other things. */
    function about(list, content, title) {
      if ((plain.length > 1 && nextToEachOther(list, plain, false)) ||
          (isQuestion && nextToEachOther(list, typedWords, false))) {
        return covered(content, plain);
      }
      if (plain.length < 2) { return 0; }
      if (content.length > 1 && hasOnly(content, plain)) {
        return weightIn(content, words) / weightOfAll;
      }
      if (!hasAll(content, plain) && hasAll(title.concat(content), plain)) {
        return covered(title, plain) * covered(content, plain);
      }
      return 0;
    }
    var results = [];
    pages.forEach(function (page, number) {
      var row = hits[number];
      var score = 0;
      var named = 0;        // how many words the title or the own name of the page has
      // The heading to open the page at: the one that is most about the question, or else
      // the one that has its rarest word.
      var heading = -1;
      var rarest = -1;
      var missed = 0;
      var i;
      // The share of the page's name that the question asks for: of its title, or, when
      // the question asks for its own name in the address whole, the share of the question
      // that this name is. "search" is all of "docs/query/search/" and a small part of
      // "why is my search slow"; "mfa" is all of "docs/admin/mfa/" and all of "mfa".
      var share = covered(page._w, plain);
      if (weightOfAll > 0 && covered(page._n, plain) === 1) {
        share = Math.max(share, weightIn(page._ao, words) / weightOfAll);
      }
      for (i = 0; i < words.length; i += 1) {
        var hit = row[i];
        if (!hit.worth) {
          missed += 1;
          if (missed > spare) { return; }  // every word must match somewhere
          continue;
        }
        if (hit.name) { named += 1; }
        if (hit.at >= 0 && words[i].rare > rarest) { heading = hit.at; rarest = words[i].rare; }
        score += Math.max(hit.name * share, hit.folder, hit.rest) * words[i].rare;
      }
      var phrase = 0;  // the share of the question that the page is named for as a whole
      if (named) {
        if (isQuestion && (nextToEachOther(page._to, typedWords, false) ||
                           nextToEachOther(page._ao, typedWords, false))) {
          phrase = 1;
        } else if (plain.length > 1 && nextToEachOther(page._to, plain, false)) {
          // All of "Testing rules" for "test rule", less than half of "Who created a
          // service account key? Check Google SecOps" for "create a service account".
          phrase = share;
        } else if (plain.length > 1 && page._w.length > 1 && hasOnly(page._w, plain)) {
          // The question asks for more than the title names: the title counts for its own
          // words, "API keys" for two of the three words of "rotate api keys".
          phrase = weightIn(page._w, words) / weightOfAll;
        }
      }
      if (phrase < 1 && (isQuestion || plain.length > 1)) {
        // The heading that is most about the question, which is also where the page is
        // opened, and the clause of the description that is: a page that says it in both
        // places counts for both, and for no more than a title that is the question.
        var inHeading = 0;
        var inClause = 0;
        for (i = 0; i < page._ho.length; i += 1) {
          var part = about(page._ho[i], page._hw[i], page._w);
          if (part > inHeading) { inHeading = part; heading = i; }
        }
        for (i = 0; i < page._co.length; i += 1) {
          inClause = Math.max(inClause, about(page._co[i], page._cw[i], page._w));
        }
        phrase = Math.max(phrase, Math.min(1, inHeading + inClause));
      }
      if (PHRASE * phrase < SUMMARY && plain.length > 1 && hasAll(page._do, plain)) {
        phrase = SUMMARY / PHRASE;
      }
      score += PHRASE * weightOfAll * phrase;
      if (typedWords !== null && typed.length === page._to.length &&
          nextToEachOther(page._to, typedWords, true)) {
        score += EXACT;
      }
      results.push({ page: page, score: score, titleHits: named,
                     heading: named === words.length ? -1 : heading });
    });
    results.sort(function (a, b) {
      return b.score - a.score ||
        a.page.t.length - b.page.t.length || (a.page.t < b.page.t ? -1 : a.page.t > b.page.t ? 1 : 0);
    });
    return results.slice(0, limit || 12);
  }

  /* The href for a result. `rootPrefix` is data-root on <html>; a prefix that starts
     with "." means the site is being read from disk, where folders need index.html. */
  function resultUrl(rootPrefix, result) {
    var path = result.page.u;
    if (rootPrefix.charAt(0) === "." && (path === "" || path.charAt(path.length - 1) === "/")) {
      path += "index.html";
    }
    var anchor = result.heading >= 0 ? "#" + result.page.h[result.heading][1] : "";
    return rootPrefix + path + anchor;
  }

  function init(doc) {
    var dialog = doc.getElementById("search-dialog");
    var input = doc.getElementById("search-input");
    var list = doc.getElementById("search-results");
    var status = doc.getElementById("search-status");
    if (!dialog || !input || !list || typeof dialog.showModal !== "function") { return; }
    var html = doc.documentElement;
    var rootPrefix = html.getAttribute("data-root") || "/";
    var index = null;
    var loading = null;
    var active = -1;

    function load() {
      if (index) { return Promise.resolve(index); }
      if (root.__searchIndex) { index = root.__searchIndex; return Promise.resolve(index); }
      if (!loading) {
        loading = fetch(html.getAttribute("data-search-index")).then(function (response) {
          if (!response.ok) { throw new Error("HTTP " + response.status); }
          return response.json();
        }).then(function (data) { index = data; return data; });
      }
      return loading;
    }

    function setActive(position) {
      var links = list.querySelectorAll("a");
      if (!links.length) { active = -1; return; }
      active = (position + links.length) % links.length;
      Array.prototype.forEach.call(links, function (link, i) {
        link.classList.toggle("is-active", i === active);
      });
      links[active].scrollIntoView({ block: "nearest" });
    }

    function render() {
      var query = input.value;
      list.textContent = "";
      active = -1;
      if (!terms(query).length) { status.textContent = ""; return; }
      if (!index) { status.textContent = "Loading the search index"; return; }
      var results = search(index, query, 12);
      status.textContent = results.length === 0 ? "No pages match." :
        results.length + (results.length === 1 ? " result" : " results");
      results.forEach(function (result) {
        var item = doc.createElement("li");
        var link = doc.createElement("a");
        var title = doc.createElement("span");
        var meta = doc.createElement("span");
        var section = doc.createElement("span");
        link.href = resultUrl(rootPrefix, result);
        title.className = "result-title";
        title.textContent = result.page.t;
        meta.className = "result-meta";
        section.className = "result-section";
        section.textContent = result.page.s || "";
        meta.appendChild(section);
        var detail = result.heading >= 0 ? result.page.h[result.heading][0] : result.page.d;
        if (detail) { meta.appendChild(doc.createTextNode((result.page.s ? " \u00b7 " : "") + detail)); }
        link.appendChild(title);
        link.appendChild(meta);
        item.appendChild(link);
        list.appendChild(item);
      });
      if (results.length) { setActive(0); }
    }

    function open() {
      if (dialog.open) { return; }
      dialog.showModal();
      input.focus();
      input.select();
      load().then(render, function () {
        status.textContent = "The search index could not be loaded.";
      });
    }

    Array.prototype.forEach.call(doc.querySelectorAll(".search-open"), function (button) {
      button.addEventListener("click", open);
    });
    input.addEventListener("input", render);
    input.addEventListener("keydown", function (event) {
      if (event.key === "ArrowDown") { event.preventDefault(); setActive(active + 1); }
      else if (event.key === "ArrowUp") { event.preventDefault(); setActive(active - 1); }
      else if (event.key === "Enter") {
        event.preventDefault();
        var links = list.querySelectorAll("a");
        if (links.length) { root.location.href = links[Math.max(active, 0)].href; }
      }
    });
    dialog.addEventListener("click", function (event) {
      if (event.target === dialog) { dialog.close(); }  // a click on the backdrop
    });
    doc.addEventListener("keydown", function (event) {
      var target = event.target;
      var typing = target && (target.isContentEditable ||
        /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName || ""));
      var slash = event.key === "/" && !event.ctrlKey && !event.metaKey && !event.altKey && !typing;
      var commandK = (event.key === "k" || event.key === "K") && (event.ctrlKey || event.metaKey);
      if (slash || commandK) { event.preventDefault(); open(); }
    });
  }

  var api = { search: search, terms: terms, asked: asked, forms: forms, resultUrl: resultUrl,
              init: init };
  root.SiteKit = root.SiteKit || {};
  root.SiteKit.search = api;
  if (typeof module === "object" && module.exports) { module.exports = api; }
})(typeof window !== "undefined" ? window : globalThis);
