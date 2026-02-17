package org.pwharned.parser

import org.pwharned.parser.ParseValue.Text
import org.pwharned.parser.ParseValue.Choice
import org.pwharned.parser.ParseValue.Many
import org.pwharned.parser.ParseValue.Empty
import org.pwharned.parser.ParseValue.Named

// Bootstrap PEG grammar - parses PEG grammar files
val pegGrammar: Grammar = Grammar(
  Map(
    "grammar" -> Rule("grammar", Peg.Seq(List(Peg.Ref("wsWithNewline"), Peg.Many(Peg.Ref("rule"))))),
    "rule" -> Rule(
      "rule",
      Peg.Seq(
        List(
          Peg.Ref("wsWithNewline"), // ADD THIS - consume any leading whitespace/blank lines

          Peg.Ref("identifier"),
          Peg.Ref("ws"),
          Peg.Literal("<-"),
          Peg.Ref("ws"),
          Peg.Ref("expression"),
          Peg.Ref("eol")
        )
      )
    ),
    "eol" -> Rule(
      "eol",
      Peg.Regex("[ \\t]*\\n") // Optional spaces/tabs, then newline
    ),
    "expression" -> Rule(
      "expression",
      Peg.Seq(
        List(
          Peg.Ref("sequence"),
          Peg.Many(
            Peg.Seq(
              List(
                Peg.Ref("ws"),
                Peg.Literal("/"),
                Peg.Ref("ws"),
                Peg.Ref("sequence")
              )
            )
          )
        )
      )
    ),
    "sequence" -> Rule("sequence", Peg.Many(Peg.Seq(List(Peg.Ref("term"), Peg.Ref("ws"))))),
    "term" -> Rule("term", Peg.Seq(List(Peg.Ref("factor"), Peg.Opt(Peg.Ref("quantifier"))))),
    "factor" -> Rule(
      "factor",
      Peg.Choice(
        List(
          Peg.Ref("stringLiteral"),
          Peg.Ref("regex"),
          Peg.Ref("identifier"),
          Peg.Seq(
            List(
              Peg.Literal("("),
              Peg.Ref("ws"),
              Peg.Ref("expression"),
              Peg.Ref("ws"),
              Peg.Literal(")")
            )
          )
        )
      )
    ),
    "quantifier" -> Rule(
      "quantifier",
      Peg.Choice(
        List(
          Peg.Literal("*"),
          Peg.Literal("+"),
          Peg.Literal("?")
        )
      )
    ),
    "stringLiteral" -> Rule(
      "stringLiteral",
      Peg.Seq(
        List(
          Peg.Literal("\""),
          Peg.Regex("[^\"]*"),
          Peg.Literal("\"")
        )
      )
    ),
    "regex" -> Rule(
      "regex",
      Peg.Seq(
        List(
          Peg.Literal("~"),
          Peg.Regex("[^~]+"),
          Peg.Literal("~")
        )
      )
    ),
    "identifier" -> Rule("identifier", Peg.Regex("[a-zA-Z_][a-zA-Z0-9_]*")),
    "ws" -> Rule("ws", Peg.Regex("[ \\t]*")),
    "wsWithNewline" -> Rule("wsWithNewline", Peg.Regex("[ \\t\\n\\r]*")) // WITH newlines

  ),
  start = "grammar"
)

// Safe interpretation - no runtime exceptions
enum InterpretError:
  case UnexpectedNode(expected: String, got: ParseValue)
  case MissingRule(name: String)
  case EmptyGrammar()
  case InvalidStructure(message: String, node: ParseValue)

type InterpretResult[T] = Either[InterpretError, T]

trait Interpret[T]:
  def apply(v: ParseValue): InterpretResult[T]

object Interpret:

  // Grammar interpreter
  given Interpret[Grammar] with
    def apply(v: ParseValue): InterpretResult[Grammar] =
      v match
        case ParseValue.Named("grammar", content) =>
          for
            rules <- summon[Interpret[List[Rule]]].apply(content)
            firstRule <- rules.headOption.toRight(InterpretError.EmptyGrammar())
          yield Grammar(rules.map(r => r.name -> r).toMap, start = firstRule.name)

        case other =>
          Left(InterpretError.UnexpectedNode("grammar", other))
  given Interpret[List[Rule]] with
    def apply(v: ParseValue): InterpretResult[List[Rule]] =
      v match
        case ParseValue.Seq(parts) =>
          // Look for Many(rules) inside the Seq
          parts.collectFirst { case ParseValue.Many(nodes) =>
            nodes
          } match
            case Some(ruleNodes) =>
              val ruleResults = ruleNodes.map(summon[Interpret[Rule]].apply)
              sequence(ruleResults)
            case None =>
              // Fallback: try to find rule nodes directly
              val ruleResults = parts.collect { case node @ ParseValue.Named("rule", _) =>
                summon[Interpret[Rule]].apply(node)
              }
              if ruleResults.isEmpty then Right(Nil)
              else sequence(ruleResults)

        case ParseValue.Many(nodes) =>
          val ruleResults = nodes.map(summon[Interpret[Rule]].apply)
          sequence(ruleResults)

        case ParseValue.Empty() =>
          Right(Nil)

        case other =>
          Left(InterpretError.UnexpectedNode("Seq|Many of rules", other))

  // Single rule interpreter
  given Interpret[Rule] with
    def apply(v: ParseValue): InterpretResult[Rule] =
      v match
        case ParseValue.Named("rule", ParseValue.Seq(parts)) =>
          for
            nameNode <- findNamed("identifier", parts)
            exprNode <- findNamed("expression", parts)
            name <- summon[Interpret[String]].apply(nameNode)
            peg <- summon[Interpret[Peg]].apply(exprNode)
          yield Rule(name, peg)

        case other =>
          Left(InterpretError.UnexpectedNode("rule", other))
  given Interpret[Peg] with
    def apply(v: ParseValue): InterpretResult[Peg] =
      v match
        case ParseValue.Named("expression", ParseValue.Seq(parts)) =>
          // First sequence
          val firstSeq = parts.collectFirst { case node @ ParseValue.Named("sequence", _) =>
            node
          }.toList

          // Additional sequences from Many (the / alternatives)
          val additionalSeqs = parts
            .collectFirst { case ParseValue.Many(nodes) =>
              nodes.collect { case ParseValue.Seq(seqParts) =>
                seqParts.collectFirst { case node @ ParseValue.Named("sequence", _) => node }
              }.flatten
            }
            .getOrElse(Nil)

          val allSequences = firstSeq ++ additionalSeqs

          allSequences match
            case single :: Nil =>
              interpretSequence(single)
            case multiple if multiple.nonEmpty =>
              val seqResults = multiple.map(interpretSequence)
              sequence(seqResults).map(Peg.Choice.apply)
            case Nil =>
              Left(InterpretError.InvalidStructure("No sequences in expression", v))

        case ParseValue.Named("factor", content) =>
          interpretFactor(content)

        // ADD THIS NEW CASE:
        case ParseValue.Named("term", ParseValue.Seq(parts)) =>
          for
            factorNode <- findNamed("factor", parts)
            factor <- this.apply(factorNode)
            quantNode = parts.collectFirst { case n @ ParseValue.Named("quantifier", _) => n }
            result <- quantNode match
              case Some(qNode) => applyQuantifier(factor, qNode)
              case None        => Right(factor)
          yield result

        case other =>
          Left(InterpretError.UnexpectedNode("expression|factor|term", other))
  // String interpreter (for identifiers, literals)
  given Interpret[String] with
    def apply(v: ParseValue): InterpretResult[String] =
      v match
        case ParseValue.Text(s, _, _) =>
          Right(s)

        case ParseValue.Named(_, inner) =>
          this.apply(inner)

        case ParseValue.Seq(parts) =>
          sequence(parts.map(this.apply)).map(_.mkString)

        case other =>
          Left(InterpretError.UnexpectedNode("Text|Named|Seq", other))

  // Helper: interpret a sequence node
  private def interpretSequence(node: ParseValue): InterpretResult[Peg] =
    node match
      case ParseValue.Named("sequence", ParseValue.Many(termNodes)) =>
        // Each termNode is Seq(List(Named(term,...), Named(ws,...)))
        // We need to extract just the term
        val termResults = termNodes
          .collect { case ParseValue.Seq(parts) =>
            parts.collectFirst { case t @ ParseValue.Named("term", _) =>
              t
            }
          }
          .flatten
          .map(summon[Interpret[Peg]].apply)

        sequence(termResults).map { terms =>
          if terms.size == 1 then terms.head
          else Peg.Seq(terms)
        }

      case ParseValue.Named("sequence", ParseValue.Empty()) =>
        Right(Peg.Seq(Nil))

      case other =>
        Left(InterpretError.UnexpectedNode("sequence", other))

  // Helper: interpret a factor node
  private def interpretFactor(content: ParseValue): InterpretResult[Peg] =
    content match
      case ParseValue.Named("stringLiteral", ParseValue.Seq(parts)) =>
        parts.lift(1) match
          case Some(textNode) =>
            summon[Interpret[String]].apply(textNode).map(Peg.Literal.apply)
          case None =>
            Left(InterpretError.InvalidStructure("Missing text in string literal", content))

      case ParseValue.Named("regex", ParseValue.Seq(parts)) =>
        parts.lift(1) match
          case Some(patternNode) =>
            summon[Interpret[String]].apply(patternNode).map(Peg.Regex.apply)
          case None =>
            Left(InterpretError.InvalidStructure("Missing pattern in regex", content))

      case ParseValue.Named("identifier", _) =>
        summon[Interpret[String]].apply(content).map(Peg.Ref.apply)

      case ParseValue.Seq(parts) =>
        // Grouped expression: ( expr )
        findNamed("expression", parts)
          .flatMap(summon[Interpret[Peg]].apply)

      case ParseValue.Choice(selected) =>
        summon[Interpret[Peg]].apply(selected)

      case other =>
        Left(InterpretError.UnexpectedNode("factor", other))

  // Helper: apply quantifier
  private def applyQuantifier(peg: Peg, quantNode: ParseValue): InterpretResult[Peg] =
    quantNode match
      case ParseValue.Named("quantifier", ParseValue.Text(q, _, _)) =>
        Right(q match
          case "*" => Peg.Many(peg)
          case "+" => Peg.Seq(List(peg, Peg.Many(peg)))
          case "?" => Peg.Opt(peg)
          case _   => peg
        )

      case ParseValue.Named("quantifier", ParseValue.Choice(ParseValue.Text(q, _, _))) =>
        Right(q match
          case "*" => Peg.Many(peg)
          case "+" => Peg.Seq(List(peg, Peg.Many(peg)))
          case "?" => Peg.Opt(peg)
          case _   => peg
        )

      case other =>
        Left(InterpretError.UnexpectedNode("quantifier", other))

  // Utility: sequence a list of Either into Either of list
  private def sequence[T](results: List[InterpretResult[T]]): InterpretResult[List[T]] =
    results.foldRight[InterpretResult[List[T]]](Right(Nil)) {
      case (Right(x), Right(xs)) => Right(x :: xs)
      case (Left(e), _)          => Left(e)
      case (_, Left(e))          => Left(e)
    }

  // Utility: find named node in a list
  private def findNamed(name: String, parts: List[ParseValue]): InterpretResult[ParseValue] =
    parts
      .collectFirst { case node @ ParseValue.Named(`name`, _) =>
        node
      }
      .toRight(InterpretError.MissingRule(name))

// Updated parseGrammarFile
def parseGrammarFile(text: String): Grammar =
  parsePeg(pegGrammar, text) match
    case Result.Ok(_, tree) =>
      summon[Interpret[Grammar]].apply(tree) match
        case Right(grammar) => grammar
        case Left(error)    => throw new IllegalArgumentException(s"Failed to interpret grammar: $error")

    case Result.Fail(msg, pos) =>
      throw new IllegalArgumentException(s"Failed to parse grammar at position $pos: $msg")
