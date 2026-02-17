package org.pwharned.parser

sealed trait ParseValue
object ParseValue:
  case class Text(s: String, start: Int, end: Int) extends ParseValue
  case class Seq(values: List[ParseValue]) extends ParseValue
  case class Choice(selected: ParseValue) extends ParseValue
  case class Many(values: List[ParseValue]) extends ParseValue
  case class Empty() extends ParseValue
  case class Named(ruleName: String, value: ParseValue) extends ParseValue
