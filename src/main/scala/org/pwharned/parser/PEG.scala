package org.pwharned.parser
import scala.quoted.*

enum Peg:
  case Seq(parts: List[Peg])
  case Choice(options: List[Peg])
  case Literal(text: String)
  case Regex(pattern: String)
  case Ref(name: String)
  case Many(p: Peg)
  case Opt(p: Peg)

case class Rule(name: String, body: Peg)
case class Grammar(rules: Map[String, Rule], start: String)

case class Input(s: String, pos: Int):
  def atEnd = pos >= s.length
  def slice(from: Int, to: Int) = s.substring(from, to)

type MemoKey = (String, Int)
type Memo = scala.collection.mutable.Map[MemoKey, Result]

def parsePeg(grammar: Grammar, input: String): Result =
  val memo = scala.collection.mutable.Map.empty[MemoKey, Result]
  evalPeg(grammar, Peg.Ref(grammar.start), Input(input, 0), memo) // Use Ref, not startRule.body

def evalPeg(grammar: Grammar, peg: Peg, in: Input, memo: Memo): Result =
  peg match
    case Peg.Literal(text) =>
      if in.s.startsWith(text, in.pos) then
        Result.Ok(
          in.copy(pos = in.pos + text.length),
          ParseValue.Text(text, in.pos, in.pos + text.length)
        )
      else Result.Fail(s"Expected '$text'", in.pos)
    case Peg.Regex(pattern) =>
      val r = pattern.r
      r.findPrefixMatchOf(in.s.substring(in.pos)) match
        case Some(m) =>
          val matched = m.matched
          Result.Ok(
            in.copy(pos = in.pos + m.end),
            ParseValue.Text(matched, in.pos, in.pos + m.end)
          )
        case None =>
          Result.Fail(s"Expected /$pattern/", in.pos)
    case Peg.Seq(parts) =>
      var cur = in
      val values = List.newBuilder[ParseValue]
      var failed: Option[Result.Fail] = None

      for p <- parts if failed.isEmpty do

        evalPeg(grammar, p, cur, memo) match
          case ok: Result.Ok =>
            cur = ok.next
            values += ok.value
          case f: Result.Fail =>
            failed = Some(f)

      failed match
        case Some(f) => f
        case None    => Result.Ok(cur, ParseValue.Seq(values.result()))
    case Peg.Choice(options) =>
      options.iterator
        .map(evalPeg(grammar, _, in, memo))
        .collectFirst { case ok: Result.Ok => ok }
        .getOrElse(Result.Fail("No choice matched", in.pos))
    case Peg.Many(p) =>
      var cur = in
      val values = List.newBuilder[ParseValue]
      var done = false
      while !done do
        evalPeg(grammar, p, cur, memo) match
          case ok: Result.Ok =>
            if ok.next.pos == cur.pos then done = true
            else
              cur = ok.next
              values += ok.value
          case _ => done = true
      Result.Ok(cur, ParseValue.Many(values.result()))
    case Peg.Opt(p) =>
      evalPeg(grammar, p, in, memo) match
        case ok: Result.Ok => ok
        case _             => Result.Ok(in, ParseValue.Empty())
    case Peg.Ref(name) =>
      val rule = grammar.rules(name)
      evalPeg(grammar, rule.body, in, memo) match
        case Result.Ok(next, value) =>
          Result.Ok(next, ParseValue.Named(name, value)) // Wrap with rule name
        case f: Result.Fail => f

def parseExpr(rhs: String): Peg =
  if rhs.startsWith("\"") then Peg.Literal(rhs.stripPrefix("\"").stripSuffix("\""))
  else if rhs.startsWith("/") then Peg.Regex(rhs.stripPrefix("/").stripSuffix("/"))
  else Peg.Ref(rhs)

inline def validateSelect(inline sql: String): Unit =
  ${ validateSelectImpl('sql) }

def validateSelectImpl(sqlExpr: Expr[String])(using Quotes): Expr[Unit] =
  val sql = sqlExpr.valueOrAbort
  inline def selectGrammar = scala.io.Source.fromResource("grammars/select.peg").mkString
  val grammar = parseGrammarFile(selectGrammar)
  parsePeg(grammar, sql) match
    case Result.Ok(next, _) if next.atEnd => // ✅ Check all input consumed
      '{ () }
    case Result.Ok(next, _) => // ❌ Partial match - input remaining
      val remaining = next.s.substring(next.pos)
      quotes.reflect.report.error(
        s"SQL parsed but unexpected input at position ${next.pos}: '$remaining'\nSQL: $sql"
      )
      '{ () }
    case Result.Fail(msg, pos) =>
      quotes.reflect.report.error(s"Invalid SQL at $pos: $msg\nSQL: $sql")
      '{ () }
