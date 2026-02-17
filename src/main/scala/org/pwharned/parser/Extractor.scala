package org.pwharned.parser

/** Type-driven extraction from ParseValue trees To extract a type T, provide a given Extractor[T]
  */
trait Extractor[T]:
  def extract(pv: ParseValue): Either[ExtractionError, T]

case class ExtractionError(message: String, context: ParseValue):
  override def toString: String =
    s"$message\nContext: ${context.toString.take(200)}..."

/** Traversal utilities for navigating ParseValue trees These handle all the recursion so extractors don't need to
  */
object Traverse:

  /** Finds first text node anywhere in tree, unwrapping all wrappers
    */
  object AnyText:
    def unapply(pv: ParseValue): Option[String] = pv match
      case ParseValue.Text(s, _, _)    => Some(s)
      case ParseValue.Named(_, inner)  => unapply(inner)
      case ParseValue.Seq(parts)       => parts.flatMap(unapply).headOption
      case ParseValue.Many(parts)      => parts.flatMap(unapply).headOption
      case ParseValue.Choice(selected) => unapply(selected)
      case ParseValue.Empty()          => None

  /** Finds first Named node with given name, searching recursively
    */
  def findNamed(name: String)(pv: ParseValue): Option[ParseValue] =
    def search(v: ParseValue): Option[ParseValue] = v match
      case n @ ParseValue.Named(`name`, _) => Some(n)
      case ParseValue.Named(_, inner)      => search(inner)
      case ParseValue.Seq(parts)           => parts.flatMap(search).headOption
      case ParseValue.Many(parts)          => parts.flatMap(search).headOption
      case ParseValue.Choice(selected)     => search(selected)
      case _                               => None
    search(pv)

  /** Finds ALL Named nodes with given name, searching entire tree
    */
  def allNamed(name: String)(pv: ParseValue): List[ParseValue] =
    def search(v: ParseValue): List[ParseValue] = v match
      case n @ ParseValue.Named(`name`, _) => List(n)
      case ParseValue.Named(_, inner)      => search(inner)
      case ParseValue.Seq(parts)           => parts.flatMap(search)
      case ParseValue.Many(parts)          => parts.flatMap(search)
      case ParseValue.Choice(selected)     => search(selected)
      case _                               => Nil
    search(pv)

  /** Extract content from Named wrapper
    */
  def content(pv: ParseValue): Option[ParseValue] = pv match
    case ParseValue.Named(_, inner) => Some(inner)
    case _                          => None

  /** Extract Seq parts
    */
  def parts(pv: ParseValue): Option[List[ParseValue]] = pv match
    case ParseValue.Seq(list)       => Some(list)
    case ParseValue.Named(_, inner) => parts(inner)
    case _                          => None

  /** Extension methods for convenient extraction
    */
extension (pv: ParseValue)
  def extractAs[T](using ext: Extractor[T]): Either[ExtractionError, T] =
    ext.extract(pv)

  def expectAs[T](using ext: Extractor[T]): T =
    ext
      .extract(pv)
      .fold(
        error => throw new IllegalArgumentException(error.toString),
        identity
      )

// ADD THIS:
extension (list: List[ParseValue])
  def extractAll[T](using ext: Extractor[T]): Either[ExtractionError, List[T]] =
    list.map(ext.extract).traverse

/** Helper for converting List[Either[A, B]] to Either[A, List[B]]
  */
extension [A, B](list: List[Either[A, B]])
  def traverse: Either[A, List[B]] =
    list.foldRight(Right(Nil): Either[A, List[B]]) {
      case (Right(b), Right(bs)) => Right(b :: bs)
      case (Left(a), _)          => Left(a)
      case (_, Left(a))          => Left(a)
    }

extension [A, B](opt: Option[Either[A, B]])
  def sequence: Either[A, Option[B]] = opt match
    case Some(Right(b)) => Right(Some(b))
    case Some(Left(a))  => Left(a)
    case None           => Right(None)
